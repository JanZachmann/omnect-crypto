use anyhow::{Context, Result};
use byteorder::{BigEndian, ReadBytesExt};
use log::debug;
use std::collections::HashSet;
use std::io::Cursor;
use std::sync::Once;
use x509_parser::asn1_rs::{oid, Any, DerParser, Error, Oid, Sequence, SequenceIterator, Set};
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::oid_registry::OID_PKCS9_EXTENSION_REQUEST;
use x509_parser::prelude::FromDer;

const OID_MS_EXTENSION_REQUEST: Oid = oid!(1.3.6 .1 .4 .1 .311 .2 .1 .14);

static OPENSSL_INIT_ONCE: Once = Once::new();

/// Accepts an ASCII host name, also with `*` as the complete first label.
/// The last label must not have only digits: an IPv4 address belongs in an
/// iPAddress entry.
fn is_valid_dns_name(name: &str) -> bool {
    let host = name.strip_prefix("*.").unwrap_or(name);
    let last_label = host.rsplit('.').next().unwrap_or(host);
    name.len() <= 253
        && !last_label.bytes().all(|byte| byte.is_ascii_digit())
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// `Oid::to_string` reads the first two numbers only from the first byte, which
/// is wrong for `2.40` and above. An invalid OID or one with a number above 63
/// bits is returned as hex bytes.
fn oid_to_string(oid: &Oid) -> String {
    // The last byte of each number has the top bit cleared.
    let numbers: Option<Vec<u64>> = oid
        .as_bytes()
        .split_inclusive(|byte| byte & 0x80 == 0)
        .map(|number| {
            let valid = number.len() <= 9 && number[0] != 0x80 && number[number.len() - 1] < 0x80;
            valid.then(|| {
                number
                    .iter()
                    .fold(0, |value, byte| value << 7 | u64::from(byte & 0x7f))
            })
        })
        .collect();
    match numbers.as_deref() {
        Some([first, rest @ ..]) => {
            // The encoding joins the first two numbers: 40 * a + b, with a <= 2.
            let a = (first / 40).min(2);
            [a, first - 40 * a]
                .iter()
                .chain(rest)
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(".")
        }
        _ => format!("{:02x?}", oid.as_bytes()),
    }
}

/// Returns the number of values of each extension request attribute. OpenSSL
/// reads both OIDs, but returns the extensions of only one value.
fn extension_request_values(csr: &[u8]) -> Result<Vec<usize>> {
    let (_, csr) = Sequence::from_der(csr)?;
    let (_, info) = Sequence::from_der(&csr.content)?;
    // version, subject, public key, attributes
    let fields = info.der_sequence_of::<Any, Error>()?;
    let attributes = fields.get(3).map_or(&[][..], |field| field.data);

    let mut requests = vec![];
    for attribute in SequenceIterator::<Sequence, DerParser>::new(attributes) {
        let attribute = attribute?;
        let (values, oid) = Oid::from_der(&attribute.content)?;
        if oid == OID_PKCS9_EXTENSION_REQUEST || oid == OID_MS_EXTENSION_REQUEST {
            let (_, values) = Set::from_der(values)?;
            requests.push(values.der_set_of::<Any, Error>()?.len());
        }
    }
    Ok(requests)
}

/// RSA needs 2048 bits, every other key type 128 security bits. OpenSSL
/// rounds the security bits, so RSA keys a little smaller than 2048 bits also
/// get 112 and a security bits limit cannot reject them.
fn check_key_size<T: openssl::pkey::HasPublic>(key: &openssl::pkey::PKeyRef<T>) -> Result<()> {
    match key.id() {
        openssl::pkey::Id::RSA | openssl::pkey::Id::RSA_PSS => anyhow::ensure!(
            key.bits() >= 2048,
            "RSA key has {} bits, the minimum is 2048",
            key.bits()
        ),
        _ => {
            // OpenSSL 1.1 returns a negative value when it cannot tell the
            // security bits, and the openssl crate casts it to u32.
            let security_bits = key.security_bits() as i32;
            anyhow::ensure!(
                security_bits >= 128,
                "key has {security_bits} security bits, the minimum is 128"
            )
        }
    }
    Ok(())
}

fn default_basic_constraints() -> Result<openssl::x509::X509Extension, openssl::error::ErrorStack> {
    openssl::x509::extension::BasicConstraints::new()
        .critical()
        .build()
}

fn default_extended_key_usage() -> Result<openssl::x509::X509Extension, openssl::error::ErrorStack>
{
    openssl::x509::extension::ExtendedKeyUsage::new()
        .critical()
        .client_auth()
        .build()
}

fn default_key_usage() -> Result<openssl::x509::X509Extension, openssl::error::ErrorStack> {
    openssl::x509::extension::KeyUsage::new()
        .critical()
        .digital_signature()
        .build()
}

/// Decides whether a CSR may request CA rights: the basic constraint CA:TRUE or
/// the key usages keyCertSign and cRLSign.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaRights {
    /// A CSR that requests CA rights is an error.
    Deny,
    /// The certificate gets the CA rights that the CSR requests.
    Allow,
}

#[derive(Clone)]
pub struct Crypto {
    pub ca_key: openssl::pkey::PKey<openssl::pkey::Private>,
    pub ca_cert_stack: Vec<openssl::x509::X509>,
    pub verify_flags: openssl::x509::verify::X509VerifyFlags,
}

impl Crypto {
    pub fn new(ca_key: &[u8], ca_cert: &[u8]) -> Result<Self> {
        OPENSSL_INIT_ONCE.call_once(openssl::init);

        let ca_key = openssl::rsa::Rsa::private_key_from_pem(ca_key)?;
        let ca_key = openssl::pkey::PKey::from_rsa(ca_key)?;
        check_key_size(&ca_key).context("CA key is too small")?;
        let ca_cert_stack = openssl::x509::X509::stack_from_pem(ca_cert)?;
        anyhow::ensure!(!ca_cert_stack.is_empty(), "no CA certificate found");
        for (i, cert) in ca_cert_stack.iter().enumerate() {
            let key = cert.public_key()?;
            check_key_size(&key)
                .with_context(|| format!("CA certificate {} key is too small", i + 1))?;
        }
        let verify_flags = openssl::x509::verify::X509VerifyFlags::POLICY_CHECK;

        Ok(Crypto {
            ca_key,
            ca_cert_stack,
            verify_flags,
        })
    }

    pub fn create_cert_and_key(&self, name: &str, days: u32) -> Result<(Vec<u8>, Vec<u8>)> {
        let key = openssl::rsa::Rsa::generate(4096).with_context(|| "Could not generate key.")?;
        let private_key_pem = key.private_key_to_pem()?;

        let pub_key =
            openssl::rsa::Rsa::from_public_components(key.n().to_owned()?, key.e().to_owned()?)?;

        let pkey = openssl::pkey::PKey::from_rsa(pub_key)?;

        let device_cert = self.create_cert(&pkey, name, &None, days, CaRights::Deny)?;
        let device_cert_pem = device_cert.to_pem()?;

        Ok((device_cert_pem, private_key_pem))
    }

    pub fn default_extensions(
        &self,
        cert_builder: &mut openssl::x509::X509Builder,
    ) -> Result<(), anyhow::Error> {
        cert_builder.append_extension(default_basic_constraints()?)?;
        cert_builder.append_extension(default_extended_key_usage()?)?;
        cert_builder.append_extension(default_key_usage()?)?;
        Ok(())
    }

    /// Copies the supported extensions of a CSR. If it does not request a CA
    /// certificate, missing basic constraints get the default, and so do key
    /// usage and extended key usage if the CSR has neither of them.
    /// An extension that occurs more than once is an error.
    ///
    /// The caller must reject a CSR with more than one extension request:
    /// `X509Req::extensions` returns the extensions of only one.
    pub fn copy_extensions(
        &self,
        extensions: &openssl::stack::Stack<openssl::x509::X509Extension>,
        cert_builder: &mut openssl::x509::X509Builder,
        ca_cert: &openssl::x509::X509,
        ca_rights: CaRights,
    ) -> Result<(), anyhow::Error> {
        let mut has_basic_constraints = false;
        let mut has_key_usage = false;
        let mut has_extended_key_usage = false;
        let mut is_ca = false;
        let mut key_cert_sign = false;
        let mut crl_sign = false;
        let mut seen_oids = HashSet::new();
        for ext in extensions.iter() {
            let ext_der = ext.to_der()?;
            debug!("{:x?}", ext_der);
            let res = x509_parser::extensions::X509Extension::from_der(ext_der.as_ref());
            match res {
                Ok((_rem, ext)) => {
                    debug!("Extension OID: {}", ext.oid);
                    debug!("  Critical: {}", ext.critical);
                    // RFC 5280 allows each extension only once.
                    anyhow::ensure!(
                        seen_oids.insert(ext.oid.as_bytes().to_vec()),
                        "CSR has the extension {} more than once",
                        oid_to_string(&ext.oid)
                    );
                    let parsed_ext = ext.parsed_extension();
                    match parsed_ext {
                        ParsedExtension::SubjectAlternativeName(san) => {
                            anyhow::ensure!(
                                !san.general_names.is_empty(),
                                "CSR has an empty subject alternative name extension"
                            );
                            let ext_ctx = cert_builder.x509v3_context(Some(ca_cert), None);
                            let mut san_ext =
                                &mut openssl::x509::extension::SubjectAlternativeName::new();
                            if ext.critical {
                                san_ext = san_ext.critical();
                            }

                            for item in san.general_names.iter() {
                                let unsupported = match item {
                                    GeneralName::DNSName(name) => {
                                        anyhow::ensure!(
                                            is_valid_dns_name(name),
                                            "CSR has an invalid entry in the subject alternative name: DNS name {name:?}"
                                        );
                                        san_ext.dns(name);
                                        continue;
                                    }
                                    GeneralName::IPAddress(ip) => {
                                        if ip.len() == 4 {
                                            // ipv4
                                            // ip is in network byte order (bit endian)
                                            let mut rdr = Cursor::new(ip);
                                            let addr = rdr.read_u32::<BigEndian>().unwrap();
                                            let ipv4 = std::net::Ipv4Addr::from(addr);
                                            san_ext.ip(&ipv4.to_string());
                                        } else if ip.len() == 16 {
                                            // ipv6
                                            // ip is in network byte order (bit endian)
                                            let mut rdr = Cursor::new(ip);
                                            let addr = rdr.read_u128::<BigEndian>().unwrap();
                                            let ipv6 = std::net::Ipv6Addr::from(addr);
                                            san_ext.ip(&ipv6.to_string());
                                        } else {
                                            anyhow::bail!(
                                                "CSR has an invalid entry in the subject alternative name: IP address with {} bytes",
                                                ip.len()
                                            );
                                        }
                                        continue;
                                    }
                                    // The parser reports an undecodable name as `Invalid`.
                                    GeneralName::Invalid(tag, _) => {
                                        anyhow::bail!(
                                            "CSR has an invalid entry in the subject alternative name: GeneralName type {}",
                                            tag.0
                                        );
                                    }
                                    GeneralName::OtherName(oid, _) => {
                                        format!("otherName {}", oid_to_string(oid))
                                    }
                                    GeneralName::RFC822Name(name) => {
                                        format!("rfc822Name {name:?}")
                                    }
                                    GeneralName::X400Address(_) => "x400Address".to_string(),
                                    GeneralName::DirectoryName(_) => "directoryName".to_string(),
                                    GeneralName::EDIPartyName(_) => "ediPartyName".to_string(),
                                    GeneralName::URI(uri) => format!("URI {uri:?}"),
                                    GeneralName::RegisteredID(oid) => {
                                        format!("registeredID {}", oid_to_string(oid))
                                    }
                                };
                                anyhow::bail!(
                                    "CSR has an unsupported entry in the subject alternative name: {unsupported}"
                                );
                            }
                            let san_ext = san_ext.build(&ext_ctx)?;
                            cert_builder.append_extension(san_ext)?;
                        }
                        ParsedExtension::KeyUsage(ku) => {
                            has_key_usage = true;
                            key_cert_sign = ku.key_cert_sign();
                            crl_sign = ku.crl_sign();
                            // RFC 5280 defines 9 usage bits.
                            anyhow::ensure!(
                                ku.flags & 0x1ff != 0,
                                "CSR has a key usage extension without a known usage"
                            );
                            let mut out = &mut openssl::x509::extension::KeyUsage::new();
                            if ext.critical {
                                out = out.critical();
                            }
                            if ku.crl_sign() {
                                out = out.crl_sign();
                            }
                            if ku.data_encipherment() {
                                out = out.data_encipherment();
                            }
                            if ku.decipher_only() {
                                out = out.decipher_only();
                            }
                            if ku.digital_signature() {
                                out = out.digital_signature();
                            }
                            if ku.encipher_only() {
                                out = out.encipher_only();
                            }
                            if ku.key_agreement() {
                                out = out.key_agreement();
                            }
                            if ku.key_cert_sign() {
                                out = out.key_cert_sign();
                            }
                            if ku.key_encipherment() {
                                out = out.key_encipherment();
                            }
                            if ku.non_repudiation() {
                                out = out.non_repudiation();
                            }
                            cert_builder.append_extension(out.build()?)?;
                        }
                        ParsedExtension::BasicConstraints(bc) => {
                            has_basic_constraints = true;
                            is_ca = bc.ca;
                            let mut out = &mut openssl::x509::extension::BasicConstraints::new();
                            if ext.critical {
                                out = out.critical();
                            }
                            if bc.ca {
                                out = out.ca().pathlen(0);
                            }
                            // Security constraint - least priviledge:
                            //   Do not copy pathlen from CSR, instead force it to 0 so the cert only can sign leaf certs.
                            // Next line would use pathlen from CSR:
                            //   if bc.path_len_constraint.is_some() { out = out.pathlen(bc.path_len_constraint.unwrap()); }
                            cert_builder.append_extension(out.build()?)?;
                        }
                        ParsedExtension::ExtendedKeyUsage(eku) => {
                            has_extended_key_usage = true;
                            anyhow::ensure!(
                                !eku.ocsp_signing && !eku.any,
                                "CSR requests a forbidden extended key usage (OCSPSigning or anyExtendedKeyUsage)"
                            );
                            anyhow::ensure!(
                                eku.other.is_empty(),
                                "CSR requests an unsupported extended key usage: {}",
                                eku.other
                                    .iter()
                                    .map(oid_to_string)
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            );
                            anyhow::ensure!(
                                eku.client_auth
                                    || eku.code_signing
                                    || eku.email_protection
                                    || eku.server_auth
                                    || eku.time_stamping,
                                "CSR has an empty extended key usage extension"
                            );
                            let mut out = &mut openssl::x509::extension::ExtendedKeyUsage::new();
                            if ext.critical {
                                out = out.critical();
                            }
                            if eku.client_auth {
                                out = out.client_auth();
                            }
                            if eku.code_signing {
                                out = out.code_signing();
                            }
                            if eku.email_protection {
                                out = out.email_protection();
                            }
                            if eku.server_auth {
                                out = out.server_auth();
                            }
                            if eku.time_stamping {
                                out = out.time_stamping();
                            }
                            cert_builder.append_extension(out.build()?)?;
                        }
                        ParsedExtension::ParseError { error } => {
                            anyhow::bail!(
                                "CSR has an extension {} that cannot be parsed: {error}",
                                oid_to_string(&ext.oid)
                            );
                        }
                        _ => {
                            anyhow::ensure!(
                                !ext.critical,
                                "CSR has a critical extension {} that is not supported",
                                oid_to_string(&ext.oid)
                            );
                            debug!("ignore extension: {}", oid_to_string(&ext.oid));
                        }
                    }
                }
                Err(err) => anyhow::bail!("CSR has an extension that cannot be parsed: {err}"),
            }
        }

        anyhow::ensure!(
            ca_rights == CaRights::Allow || !(is_ca || key_cert_sign || crl_sign),
            "CSR requests CA rights (CA:TRUE, keyCertSign or cRLSign), but the caller does not allow them"
        );
        // The defaults do not fit a CA: without keyCertSign it cannot sign, and
        // its extended key usage also limits the certificates below it.
        if is_ca {
            return Ok(());
        }
        // RFC 5280 allows keyCertSign only together with CA:TRUE.
        anyhow::ensure!(
            !key_cert_sign,
            "CSR requests the key usage keyCertSign without the basic constraint CA:TRUE"
        );
        if !has_basic_constraints {
            cert_builder.append_extension(default_basic_constraints()?)?;
        }
        // A default next to a requested usage can contradict it, e.g. clientAuth
        // next to a key usage without digitalSignature.
        if !has_key_usage && !has_extended_key_usage {
            cert_builder.append_extension(default_extended_key_usage()?)?;
            cert_builder.append_extension(default_key_usage()?)?;
        }
        Ok(())
    }

    /// Without a CSR, the certificate has the subject `cn` and never gets CA
    /// rights, also with `CaRights::Allow`. A subject that equals the subject
    /// of a CA certificate in the chain is an error.
    ///
    /// Two subjects are equal if OpenSSL's name compare says so, or if they
    /// have the same attribute types in the same order and the values are
    /// equal after a string preparation based on RFC 4518. A verifier can
    /// still take more names as equal than this second compare does:
    ///
    /// - There is no full case folding. Each character is lowercased on its
    ///   own, so e.g. `ß` and `ss` are different.
    /// - Only the characters that RFC 4518 maps to nothing are removed, not
    ///   every character of the Unicode category Cc or Cf.
    /// - The values of a multi-valued RDN are compared in their order, not as
    ///   a set.
    /// - Letters from other scripts that look the same, e.g. Cyrillic `а` and
    ///   Latin `a`, are different.
    /// - A T61String is decoded as Latin-1, as OpenSSL does. A verifier that
    ///   decodes it as UTF-8 can get another value.
    pub fn create_cert(
        &self,
        pub_key: &openssl::pkey::PKey<openssl::pkey::Public>,
        cn: &str,
        csr: &Option<openssl::x509::X509Req>,
        days: u32,
        ca_rights: CaRights,
    ) -> Result<openssl::x509::X509> {
        check_key_size(pub_key)?;
        // RFC 5280: the serial number must be positive and have at most 20 bytes. DER needs one bit for the sign.
        let mut serial_number = openssl::bn::BigNum::new()?;
        serial_number.rand(159, openssl::bn::MsbOption::ONE, false)?;
        let serial_number_asn = openssl::asn1::Asn1Integer::from_bn(&serial_number)?;
        let not_before = openssl::asn1::Asn1Time::days_from_now(0)?;
        let not_after = openssl::asn1::Asn1Time::days_from_now(days)?;

        let subject_name = match csr {
            Some(csr) => csr.subject_name(),
            None => {
                let mut subject_name = openssl::x509::X509NameBuilder::new()?;
                subject_name.append_entry_by_text("C", "DE")?;
                subject_name.append_entry_by_text("ST", "BY")?;
                subject_name.append_entry_by_text("O", "conplement AG")?;
                subject_name.append_entry_by_text("CN", cn)?;
                &subject_name.build()
            }
        };
        // A certificate with the subject of a CA can stand in for that CA:
        // verifiers take it as self-issued, which pathlen does not count,
        // and can take it as the issuer of a chain or a CRL.
        for ca_cert in &self.ca_cert_stack {
            anyhow::ensure!(
                subject_name.try_cmp(ca_cert.subject_name())? != std::cmp::Ordering::Equal
                    && !names_equal_after_normalization(subject_name, ca_cert.subject_name()),
                "subject is the subject of a CA certificate in the chain"
            );
        }

        let mut cert_builder = openssl::x509::X509Builder::new()?;
        cert_builder.set_version(2)?;
        cert_builder.set_not_before(&not_before)?;
        cert_builder.set_not_after(&not_after)?;
        cert_builder.set_serial_number(&serial_number_asn)?;
        cert_builder.set_subject_name(subject_name)?;
        cert_builder.set_pubkey(pub_key)?;
        let ca_cert = self.ca_cert_stack.first().context("empty ca cert chain")?;
        let issuer = ca_cert.subject_name();
        cert_builder.set_issuer_name(issuer)?;

        match csr {
            Some(csr) => {
                let requests =
                    extension_request_values(&csr.to_der()?).context("CSR is not valid DER")?;
                anyhow::ensure!(
                    !requests.contains(&0),
                    "CSR has an extension request without a value"
                );
                anyhow::ensure!(
                    requests.iter().sum::<usize>() <= 1,
                    "CSR has more than one extension request"
                );
                let extensions = csr
                    .extensions()
                    .context("CSR has extensions that cannot be parsed")?;
                self.copy_extensions(&extensions, &mut cert_builder, ca_cert, ca_rights)?;
            }
            None => {
                self.default_extensions(&mut cert_builder)?;
            }
        }

        let ski = openssl::x509::extension::SubjectKeyIdentifier::new()
            .build(&cert_builder.x509v3_context(Some(ca_cert), None))?;
        cert_builder.append_extension(ski)?;
        let aki = openssl::x509::extension::AuthorityKeyIdentifier::new()
            .keyid(true)
            .build(&cert_builder.x509v3_context(Some(ca_cert.as_ref()), None))?;
        cert_builder.append_extension(aki)?;
        cert_builder.sign(&self.ca_key, openssl::hash::MessageDigest::sha256())?;
        let created_cert = cert_builder.build();
        self.verify_cert(&created_cert.to_pem()?)?;
        Ok(created_cert)
    }

    pub fn verify_cert(&self, cert: &[u8]) -> Result<(), anyhow::Error> {
        let cert = openssl::x509::X509::from_pem(cert)?;
        let mut truststore_builder = openssl::x509::store::X509StoreBuilder::new()?;
        for i in self.ca_cert_stack.iter() {
            truststore_builder.add_cert(i.clone())?;
        }
        truststore_builder.set_flags(self.verify_flags)?;
        let truststore = truststore_builder.build();
        let mut truststore_context = openssl::x509::X509StoreContext::new()?;
        let empty_cert_chain = openssl::stack::Stack::new()?;

        if !truststore_context.init(&truststore, &cert, &empty_cert_chain, |c| c.verify_cert())? {
            return Err(anyhow::anyhow!(
                "couldn't verify certificate against ca chain, reason: {}",
                truststore_context.error(),
            ));
        }
        Ok(())
    }

    pub fn get_csr_builder_from_key_and_cert(
        client_key: &openssl::pkey::PKey<openssl::pkey::Private>,
        client_cert: &openssl::x509::X509,
    ) -> Result<openssl::x509::X509ReqBuilder> {
        let mut exts = openssl::stack::Stack::new()?;
        exts.push(
            openssl::x509::extension::ExtendedKeyUsage::new()
                .client_auth()
                .build()?,
        )?;
        let mut csr_builder = openssl::x509::X509Req::builder()?;
        csr_builder.set_version(0)?;
        csr_builder.set_subject_name(client_cert.subject_name())?;
        csr_builder.add_extensions(&exts)?;
        csr_builder.set_pubkey(client_key)?;
        csr_builder.sign(client_key, openssl::hash::MessageDigest::sha256())?;

        Ok(csr_builder)
    }

    pub fn create_csr_from_key_and_cert_raw(
        cert_key_pem: &[u8],
        cert_pem: &[u8],
    ) -> Result<Vec<u8>> {
        let client_cert = openssl::x509::X509::from_pem(cert_pem)?;
        let client_key = openssl::rsa::Rsa::private_key_from_pem(cert_key_pem)?;
        let client_key = openssl::pkey::PKey::from_rsa(client_key)?;

        let csr_builder = Self::get_csr_builder_from_key_and_cert(&client_key, &client_cert)?;

        Ok(csr_builder.build().to_pem()?)
    }

    pub fn get_csr_builder(&self) -> Result<openssl::x509::X509ReqBuilder> {
        let key = &self.ca_key;
        let cert = self
            .ca_cert_stack
            .first()
            .ok_or_else(|| anyhow::anyhow!("empty ca cert chain"))?;
        let csr_builder = Self::get_csr_builder_from_key_and_cert(key, cert)?;

        Ok(csr_builder)
    }
}

// OpenSSL ignores only ASCII case and spaces in a name compare. A verifier
// with Unicode matching also takes e.g. fullwidth letters, ligatures or
// non-ASCII case as equal.
fn names_equal_after_normalization(
    a: &openssl::x509::X509NameRef,
    b: &openssl::x509::X509NameRef,
) -> bool {
    a.entries().count() == b.entries().count()
        && a.entries().zip(b.entries()).all(|(a, b)| {
            a.object().to_owned().as_slice() == b.object().to_owned().as_slice()
                // A value that is no string, e.g. a BIT STRING, does not
                // convert to UTF-8.
                && match (a.data().to_string(), b.data().to_string()) {
                    (Ok(a), Ok(b)) => normalize(&a) == normalize(&b),
                    (Err(_), Err(_)) => a.data().as_slice() == b.data().as_slice(),
                    _ => false,
                }
        })
}

// Based on the string preparation of RFC 4518. In place of full case folding,
// each char is lowercased on its own and a final sigma becomes a sigma. NFKC
// also runs before that because lowercase does not change some compatibility
// letters, e.g. U+1D40E.
fn normalize(value: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    let value = value
        .chars()
        .filter(|c| !is_mapped_to_nothing(*c))
        .nfkc()
        .flat_map(char::to_lowercase)
        .map(|c| if c == 'ς' { 'σ' } else { c })
        .nfkc()
        .collect::<String>();
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

// RFC 4518, section 2.2
fn is_mapped_to_nothing(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{1806}'
            | '\u{034F}'
            | '\u{180B}'..='\u{180D}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FFFC}'
            | '\u{200B}'
            | '\u{0000}'..='\u{0008}'
            | '\u{000E}'..='\u{001F}'
            | '\u{007F}'..='\u{0084}'
            | '\u{0086}'..='\u{009F}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{180E}'
            | '\u{200C}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2063}'
            | '\u{206A}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

#[cfg(test)]
mod tests {
    use anyhow::Context;
    use log::debug;

    fn create_cert_from_scatch(key: &openssl::rsa::Rsa<openssl::pkey::Private>) -> Vec<u8> {
        let mut subject_name = openssl::x509::X509NameBuilder::new().unwrap();
        subject_name
            .append_entry_by_text("CN", "test_ca_cert")
            .unwrap();
        self_signed_ca(key, &subject_name.build())
    }

    fn self_signed_ca(
        key: &openssl::rsa::Rsa<openssl::pkey::Private>,
        subject_name: &openssl::x509::X509NameRef,
    ) -> Vec<u8> {
        let serial_number = openssl::bn::BigNum::from_u32(1).unwrap();
        let serial_number_asn = openssl::asn1::Asn1Integer::from_bn(&serial_number).unwrap();
        let not_before = openssl::asn1::Asn1Time::days_from_now(0).unwrap();
        let not_after = openssl::asn1::Asn1Time::days_from_now(1).unwrap();

        let mut cert_builder = openssl::x509::X509Builder::new().unwrap();
        cert_builder.set_version(2).unwrap();
        cert_builder.set_not_before(&not_before).unwrap();
        cert_builder.set_not_after(&not_after).unwrap();
        cert_builder.set_serial_number(&serial_number_asn).unwrap();
        cert_builder.set_subject_name(subject_name).unwrap();
        let pkey = openssl::pkey::PKey::from_rsa(key.clone()).unwrap();
        cert_builder.set_pubkey(&pkey).unwrap();
        cert_builder.set_issuer_name(subject_name).unwrap();
        let basic_constraints = openssl::x509::extension::BasicConstraints::new()
            .ca()
            .critical()
            .build()
            .unwrap();
        cert_builder.append_extension(basic_constraints).unwrap();
        let key_usage = openssl::x509::extension::KeyUsage::new()
            .critical()
            .key_cert_sign()
            .crl_sign()
            .digital_signature()
            .build()
            .unwrap();
        cert_builder.append_extension(key_usage).unwrap();
        let subject_key_identitfier = openssl::x509::extension::SubjectKeyIdentifier::new()
            .build(&cert_builder.x509v3_context(None, None))
            .unwrap();
        cert_builder
            .append_extension(subject_key_identitfier)
            .unwrap();
        let authority_key_identifier = openssl::x509::extension::AuthorityKeyIdentifier::new()
            .keyid(true)
            .build(&cert_builder.x509v3_context(None, None))
            .unwrap();
        cert_builder
            .append_extension(authority_key_identifier)
            .unwrap();
        cert_builder
            .sign(&pkey, openssl::hash::MessageDigest::sha256())
            .unwrap();
        cert_builder.build().to_pem().unwrap()
    }

    #[test]
    fn returns_valid_keys_and_certs() -> Result<(), anyhow::Error> {
        let key = openssl::rsa::Rsa::generate(4096)?; // doesnt work in test context: .with_context(|| "Could not generate key.")?;
        let private_key_pem = key.private_key_to_pem()?;
        let ca_cert = create_cert_from_scatch(&key);

        let crypto = super::Crypto::new(&private_key_pem, &ca_cert)?;
        let (device_cert_pem, device_key_pem) = crypto.create_cert_and_key("TestDevice", 1)?;

        // keys and certs need to be parseable PEM
        let device_private_key = openssl::rsa::Rsa::private_key_from_pem(&device_key_pem)?;
        assert!(device_private_key.check_key()?);

        // key in cert needs to match input parameter
        let device_cert = openssl::x509::X509::from_pem(&device_cert_pem)?;
        assert_eq!(format!("{:?}", device_cert.subject_name()), "[countryName = \"DE\", stateOrProvinceName = \"BY\", organizationName = \"conplement AG\", commonName = \"TestDevice\"]");
        assert_eq!(
            format!("{:?}", device_cert.issuer_name()),
            "[commonName = \"test_ca_cert\"]"
        );
        assert_eq!(
            format!("{:?}", device_cert.signature_algorithm().object()),
            "sha256WithRSAEncryption"
        );
        for (name, value) in [
            ("Basic Constraints", "critical CA:FALSE"),
            ("Key Usage", "critical Digital Signature"),
            (
                "Extended Key Usage",
                "critical TLS Web Client Authentication",
            ),
        ] {
            assert_eq!(extension_values(&device_cert, name), [value]);
        }
        Ok(())
    }

    #[test]
    fn device_cert_passes_strict_verification() {
        let key = openssl::rsa::Rsa::generate(2048).unwrap();
        let ca_cert = create_cert_from_scatch(&key);
        let mut crypto = super::Crypto::new(&key.private_key_to_pem().unwrap(), &ca_cert).unwrap();
        crypto.verify_flags |= openssl::x509::verify::X509VerifyFlags::X509_STRICT;

        // verifies the new certificate with the flags of `crypto`
        let (cert, key) = crypto.create_cert_and_key("TestDevice", 1).unwrap();

        // this CSR has only the extended key usage clientAuth
        let csr = super::Crypto::create_csr_from_key_and_cert_raw(&key, &cert).unwrap();
        let csr = openssl::x509::X509Req::from_pem(&csr).unwrap();
        crypto
            .create_cert(
                &csr.public_key().unwrap(),
                "",
                &Some(csr),
                1,
                super::CaRights::Deny,
            )
            .unwrap();
    }

    #[test]
    fn returns_valid_csr() {
        let key = openssl::rsa::Rsa::generate(4096).unwrap();
        let private_key_pem = key.private_key_to_pem().unwrap();
        let cert_pem = create_cert_from_scatch(&key);
        let crypto = super::Crypto::new(&private_key_pem, &cert_pem).unwrap();
        let csr =
            super::Crypto::create_csr_from_key_and_cert_raw(&private_key_pem, &cert_pem).unwrap();
        let cert = crypto.ca_cert_stack.first().unwrap();
        let csr = openssl::x509::X509Req::from_pem(&csr).unwrap();
        let csr_subject = csr.subject_name().to_der().unwrap();
        let cert_subject = cert.subject_name().to_der().unwrap();

        assert!(csr.verify(csr.public_key().unwrap().as_ref()).unwrap());
        assert!(csr.verify(cert.public_key().unwrap().as_ref()).unwrap());
        assert_eq!(csr_subject, cert_subject);
    }

    #[test]
    fn can_sign_intermediate_from_csr() {
        env_logger::init();
        let rootca_key_str = std::fs::read_to_string("test-data/root-ca.key").unwrap();
        let rootca_cert_str = std::fs::read_to_string("test-data/root-ca.crt").unwrap();
        let crypto =
            crate::Crypto::new(rootca_key_str.as_bytes(), rootca_cert_str.as_bytes()).unwrap();

        let intermediate_csr_str =
            std::fs::read_to_string("test-data/intermediate-ca.csr").unwrap();
        let pkcs10 = openssl::x509::X509Req::from_pem(intermediate_csr_str.as_bytes())
            .with_context(|| "couldn't read in certificate sign request as pem")
            .unwrap();

        let pub_key = pkcs10
            .public_key()
            .with_context(|| "couldn't extract public key from certificate signing request")
            .unwrap();

        debug!("pkcs10 subject_name: {:?}", pkcs10.subject_name());
        let cname = pkcs10
            .subject_name()
            .entries_by_nid(openssl::nid::Nid::COMMONNAME)
            .next()
            .with_context(|| "failed to get common name from csr")
            .unwrap()
            .data()
            .to_string()
            .with_context(|| "couldn't convert csr cname to string")
            .unwrap();

        let cert = crypto
            .create_cert(&pub_key, &cname, &Some(pkcs10), 1, crate::CaRights::Allow)
            .unwrap();
        let response = String::from_utf8(cert.to_text().unwrap()).unwrap();

        assert!(response.contains("CA:TRUE, pathlen:0")); // Basic Constaints CA, pathlen 0 - note that CSR has pathlen 1, this change is intentional.
        assert!(response.contains("DNS:testdomain.de, IP Address:127.0.0.1")); // Subject Alternative Name
        assert!(response.contains("Digital Signature, Certificate Sign, CRL Sign"));
    }

    fn extension(name: &str, der: &[u8]) -> openssl::x509::X509Extension {
        build_extension(name, false, der)
    }

    fn critical_extension(name: &str, der: &[u8]) -> openssl::x509::X509Extension {
        build_extension(name, true, der)
    }

    fn build_extension(name: &str, critical: bool, der: &[u8]) -> openssl::x509::X509Extension {
        openssl::x509::X509Extension::new_from_der(
            &openssl::asn1::Asn1Object::from_str(name).unwrap(),
            critical,
            &openssl::asn1::Asn1OctetString::new_from_bytes(der).unwrap(),
        )
        .unwrap()
    }

    fn test_ca() -> crate::Crypto {
        let ca_key = std::fs::read("test-data/root-ca.key").unwrap();
        let ca_cert = std::fs::read("test-data/root-ca.crt").unwrap();
        crate::Crypto::new(&ca_key, &ca_cert).unwrap()
    }

    fn sign_csr_with(exts: Vec<openssl::x509::X509Extension>) -> openssl::x509::X509 {
        try_sign_csr_with(exts).unwrap()
    }

    fn try_sign_csr_with(
        exts: Vec<openssl::x509::X509Extension>,
    ) -> anyhow::Result<openssl::x509::X509> {
        try_sign_csr(csr_with(exts), crate::CaRights::Deny)
    }

    fn csr_with(exts: Vec<openssl::x509::X509Extension>) -> openssl::x509::X509Req {
        csr_with_subject(
            &openssl::x509::X509NameBuilder::new().unwrap().build(),
            exts,
        )
    }

    fn csr_with_subject(
        subject: &openssl::x509::X509NameRef,
        exts: Vec<openssl::x509::X509Extension>,
    ) -> openssl::x509::X509Req {
        let key = openssl::rsa::Rsa::generate(2048).unwrap();
        let key = openssl::pkey::PKey::from_rsa(key).unwrap();
        let mut csr_builder = openssl::x509::X509Req::builder().unwrap();
        csr_builder.set_pubkey(&key).unwrap();
        csr_builder.set_subject_name(subject).unwrap();
        if !exts.is_empty() {
            let mut stack = openssl::stack::Stack::new().unwrap();
            for ext in exts {
                stack.push(ext).unwrap();
            }
            csr_builder.add_extensions(&stack).unwrap();
        }
        csr_builder
            .sign(&key, openssl::hash::MessageDigest::sha256())
            .unwrap();
        csr_builder.build()
    }

    fn try_sign_csr(
        csr: openssl::x509::X509Req,
        ca_rights: crate::CaRights,
    ) -> anyhow::Result<openssl::x509::X509> {
        test_ca().create_cert(&csr.public_key().unwrap(), "", &Some(csr), 1, ca_rights)
    }

    fn cert_text(cert: &openssl::x509::X509) -> String {
        String::from_utf8(cert.to_text().unwrap()).unwrap()
    }

    fn assert_rejected(ext: openssl::x509::X509Extension, expected: &str) {
        match try_sign_csr_with(vec![ext]) {
            Ok(cert) => panic!("no error '{expected}', got: {}", cert_text(&cert)),
            Err(err) => assert!(err.to_string().contains(expected), "{expected}: {err:#}"),
        }
    }

    #[test]
    fn rejects_extensions_that_cannot_be_parsed() {
        // An OCTET STRING is not valid content for any of these extensions.
        for (name, oid) in [
            ("keyUsage", "2.5.29.15"),
            ("subjectAltName", "2.5.29.17"),
            ("basicConstraints", "2.5.29.19"),
            ("certificatePolicies", "2.5.29.32"),
            ("extendedKeyUsage", "2.5.29.37"),
        ] {
            assert_rejected(
                extension(name, b"\x04\x01\x00"),
                &format!("extension {oid} that cannot be parsed"),
            );
        }
    }

    #[test]
    fn rejects_broken_extension_list() {
        let csr = std::fs::read("test-data/intermediate-ca.csr").unwrap();
        let csr = openssl::x509::X509Req::from_pem(&csr).unwrap();
        let mut der = csr.to_der().unwrap();
        // The SEQUENCE tag of the first extension is 2 bytes before its OID (2.5.29.x).
        let oid = der
            .windows(4)
            .position(|bytes| bytes == b"\x06\x03\x55\x1d")
            .unwrap();
        assert_eq!(der[oid - 2], 0x30);
        der[oid - 2] = 0x04;
        let csr = openssl::x509::X509Req::from_der(&der).unwrap();

        match try_sign_csr(csr, crate::CaRights::Deny) {
            Ok(cert) => panic!("no error, got: {}", cert_text(&cert)),
            Err(err) => assert_eq!(err.to_string(), "CSR has extensions that cannot be parsed"),
        }
    }

    #[test]
    fn rejects_duplicate_extensions() {
        let key_usage = || extension("keyUsage", b"\x03\x02\x07\x80");
        let san = |name| san_with_dns_names(&[name]);
        let client_auth = || {
            extension(
                "extendedKeyUsage",
                b"\x30\x0a\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x02",
            )
        };
        let ca = critical_extension("basicConstraints", b"\x30\x03\x01\x01\xff");
        let no_ca = critical_extension("basicConstraints", b"\x30\x00");
        let key_id = || extension("subjectKeyIdentifier", b"\x04\x01\x00");
        let unknown = |der| extension("2.999.1", der);

        for (exts, oid) in [
            (vec![key_usage(), key_usage()], "2.5.29.15"),
            (
                vec![
                    key_usage(),
                    critical_extension("keyUsage", b"\x03\x02\x05\x20"),
                ],
                "2.5.29.15",
            ),
            (vec![key_usage(), client_auth(), key_usage()], "2.5.29.15"),
            (vec![san("a.de"), san("b.de")], "2.5.29.17"),
            (vec![client_auth(), client_auth()], "2.5.29.37"),
            (vec![ca, no_ca], "2.5.29.19"),
            (vec![key_id(), key_id()], "2.5.29.14"),
            (
                vec![unknown(b"\x04\x01\x00"), unknown(b"\x04\x01\x01")],
                "2.999.1",
            ),
        ] {
            let expected = format!("CSR has the extension {oid} more than once");
            match try_sign_csr_with(exts) {
                Ok(cert) => panic!("no error '{expected}', got: {}", cert_text(&cert)),
                Err(err) => assert_eq!(err.to_string(), expected),
            }
        }
    }

    #[test]
    fn skips_unsupported_extension() {
        let text = cert_text(&sign_csr_with(vec![
            extension("1.2.3.4", b"\x04\x01\x00"),
            extension("keyUsage", b"\x03\x02\x07\x80"),
        ]));
        assert!(!text.contains("1.2.3.4"), "{text}");
        assert!(text.contains("Digital Signature"), "{text}");
    }

    #[test]
    fn rejects_critical_extensions_that_are_not_copied() {
        let exts: [(&str, &[u8], &str); 4] = [
            ("1.2.3.4", b"\x04\x01\x00", "1.2.3.4"),
            ("2.999.1", b"\x04\x01\x00", "2.999.1"),
            ("subjectKeyIdentifier", b"\x04\x01\x00", "2.5.29.14"),
            // permitted subtree DNS:a.de
            (
                "nameConstraints",
                b"\x30\x0a\xa0\x08\x30\x06\x82\x04a.de",
                "2.5.29.30",
            ),
        ];
        for (name, der, oid) in exts {
            assert_rejected(
                critical_extension(name, der),
                &format!("critical extension {oid} that is not supported"),
            );
        }
    }

    #[test]
    fn rejects_san_with_invalid_entry() {
        // each SAN has the valid entry DNS:ok.de first
        let invalid_utf8 = extension("subjectAltName", b"\x30\x0a\x82\x05ok.de\x82\x01\xff");
        let ip_with_5_bytes = extension(
            "subjectAltName",
            b"\x30\x0e\x82\x05ok.de\x87\x05\x01\x02\x03\x04\x05",
        );
        for san in [invalid_utf8, ip_with_5_bytes] {
            assert_rejected(san, "invalid entry in the subject alternative name");
        }
    }

    fn san_with_dns_names(names: &[&str]) -> openssl::x509::X509Extension {
        let mut san = openssl::x509::extension::SubjectAlternativeName::new();
        for name in names {
            san.dns(name);
        }
        let builder = openssl::x509::X509Builder::new().unwrap();
        san.build(&builder.x509v3_context(None, None)).unwrap()
    }

    #[test]
    fn rejects_san_with_invalid_dns_name() {
        let long_label = format!("{}.de", "a".repeat(64));
        let long_name = format!("{}aa", "a.".repeat(126));
        assert_eq!(long_name.len(), 254);
        for name in [
            "",
            "*",
            "*.",
            ".",
            ".a.de",
            "a..de",
            "a.de.",
            "a.de\0.b.de",
            "\u{e4}.de",
            "a b.de",
            "a.de,IP:1.2.3.4",
            "a_b.de",
            "-a.de",
            "a-.de",
            "a*.de",
            "a.*.de",
            "*.*.de",
            "192.168.0.1",
            "123",
            "*.1",
            &long_label,
            &long_name,
        ] {
            assert_rejected(
                san_with_dns_names(&["ok.de", name]),
                &format!("invalid entry in the subject alternative name: DNS name {name:?}"),
            );
        }
    }

    #[test]
    fn copies_valid_dns_names() {
        let long_label = format!("{}.de", "a".repeat(63));
        let long_name = format!("{}a", "a.".repeat(126));
        assert_eq!(long_name.len(), 253);
        let names = [
            "localhost",
            "Sub-1.Example.de",
            "1a.xn--4ca.de",
            "1.example.com",
            "example.1a",
            "*.example.de",
            &long_label,
            &long_name,
        ];
        let cert = sign_csr_with(vec![san_with_dns_names(&names)]);
        let sans = cert.subject_alt_names().unwrap();
        let copied: Vec<_> = sans.iter().map(|san| san.dnsname().unwrap()).collect();
        assert_eq!(copied, names);
    }

    #[test]
    fn rejects_empty_extensions() {
        assert_rejected(
            extension("keyUsage", b"\x03\x01\x00"),
            "key usage extension without a known usage",
        );
        assert_rejected(
            extension("extendedKeyUsage", b"\x30\x00"),
            "empty extended key usage",
        );
        assert_rejected(
            extension("subjectAltName", b"\x30\x00"),
            "empty subject alternative name",
        );
    }

    #[test]
    fn rejects_san_with_unsupported_entry() {
        let entries: [(&[u8], &str); 8] = [
            // the value is UTF8String:a
            (
                b"\xa0\x0a\x06\x03\x88\x37\x01\xa0\x03\x0c\x01a",
                "otherName 2.999.1",
            ),
            (b"\x81\x03a@b", "rfc822Name \"a@b\""),
            (b"\xa3\x00", "x400Address"),
            (b"\xa4\x02\x30\x00", "directoryName"),
            (b"\xa5\x00", "ediPartyName"),
            (b"\x86\x03a:b", "URI \"a:b\""),
            (b"\x86\x03a\nb", "URI \"a\\nb\""),
            (b"\x88\x03\x88\x37\x01", "registeredID 2.999.1"),
        ];
        for (entry, name) in entries {
            let expected = format!("unsupported entry in the subject alternative name: {name}");
            for dns_name in [&b""[..], b"\x82\x05ok.de"] {
                let names = [dns_name, entry].concat();
                let san = [&[0x30, names.len() as u8], &names[..]].concat();
                assert_rejected(extension("subjectAltName", &san), &expected);
                assert_rejected(critical_extension("subjectAltName", &san), &expected);
            }
        }
    }

    #[test]
    fn copies_critical_san() {
        let san = critical_extension("subjectAltName", b"\x30\x07\x82\x05ok.de");
        let text = cert_text(&sign_csr_with(vec![san]));
        let (_, san) = text.split_once("Subject Alternative Name: ").unwrap();
        let lines: Vec<_> = san.lines().take(2).map(str::trim).collect();
        assert_eq!(lines, ["critical", "DNS:ok.de"], "{text}");
    }

    #[test]
    fn rejects_ocsp_signing_and_any_extended_key_usage() {
        for usage in ["OCSPSigning", "anyExtendedKeyUsage"] {
            let eku = openssl::x509::extension::ExtendedKeyUsage::new()
                .client_auth()
                .other(usage)
                .build()
                .unwrap();
            let err = try_sign_csr_with(vec![eku]).err().unwrap();
            assert!(
                err.to_string().contains("forbidden extended key usage"),
                "{usage}: {err}"
            );
        }
    }

    #[test]
    fn rejects_unsupported_extended_key_usage() {
        use openssl::x509::extension::ExtendedKeyUsage;

        let mixed = ExtendedKeyUsage::new()
            .client_auth()
            .other("1.2.3.4")
            .other("1.2.3.5")
            .build();
        let custom_only = ExtendedKeyUsage::new().other("2.999.1").build();
        for (eku, oids) in [(mixed, "1.2.3.4, 1.2.3.5"), (custom_only, "2.999.1")] {
            assert_rejected(
                eku.unwrap(),
                &format!("unsupported extended key usage: {oids}"),
            );
        }
    }

    #[test]
    fn converts_oid_to_string() {
        let oids: [(&[u8], &str); 8] = [
            (b"\x2b\x06\x01", "1.3.6.1"),
            (b"\x78", "2.40"),
            (b"\x88\x37\x01", "2.999.1"),
            (
                b"\x2a\xff\xff\xff\xff\xff\xff\xff\xff\x7f",
                "1.2.9223372036854775807",
            ),
            // too large number
            (
                b"\x2a\x81\x80\x80\x80\x80\x80\x80\x80\x80\x00",
                "[2a, 81, 80, 80, 80, 80, 80, 80, 80, 80, 00]",
            ),
            // last number without an end
            (b"\x2a\x03\x82", "[2a, 03, 82]"),
            // number with a leading zero
            (b"\x2a\x80\x02", "[2a, 80, 02]"),
            (b"", "[]"),
        ];
        let texts = oids.map(|(der, _)| super::oid_to_string(&super::Oid::new(der.into())));
        assert_eq!(texts, oids.map(|(_, text)| text));
    }

    #[test]
    fn uses_default_extensions_for_csr_without_extensions() {
        let text = cert_text(&sign_csr_with(vec![]));
        assert!(text.contains("CA:FALSE"), "{text}");
        assert!(!text.contains("pathlen"), "{text}");
        assert!(text.contains("TLS Web Client Authentication"), "{text}");
        assert!(text.contains("Digital Signature\n"), "{text}");
    }

    /// Returns the values of all extensions with this name in the text output.
    fn extension_values(cert: &openssl::x509::X509, name: &str) -> Vec<String> {
        let text = cert_text(cert);
        let lines: Vec<_> = text.lines().map(str::trim).collect();
        lines
            .windows(2)
            .filter_map(|pair| {
                let flag = pair[0].strip_prefix(&format!("X509v3 {name}:"))?;
                Some(format!("{flag} {}", pair[1]).trim().to_string())
            })
            .collect()
    }

    #[test]
    fn adds_defaults_for_missing_extensions() {
        const CA_FALSE: &str = "critical CA:FALSE";
        const KEY_USAGE: &str = "critical Digital Signature";
        const CLIENT_AUTH: &str = "critical TLS Web Client Authentication";

        // name and value in the CSR; basic constraints, key usage and extended
        // key usage in the certificate
        let exts: [(&str, &[u8], [&str; 3]); 7] = [
            (
                "extendedKeyUsage",
                b"\x30\x0a\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x02",
                [CA_FALSE, "", "TLS Web Client Authentication"],
            ),
            (
                "extendedKeyUsage",
                b"\x30\x0a\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x01",
                [CA_FALSE, "", "TLS Web Server Authentication"],
            ),
            (
                "keyUsage",
                b"\x03\x02\x07\x80",
                [CA_FALSE, "Digital Signature", ""],
            ),
            (
                "keyUsage",
                b"\x03\x02\x05\xe0",
                [
                    CA_FALSE,
                    "Digital Signature, Non Repudiation, Key Encipherment",
                    "",
                ],
            ),
            (
                "basicConstraints",
                b"\x30\x00",
                ["CA:FALSE", KEY_USAGE, CLIENT_AUTH],
            ),
            // DNS:ok.de
            (
                "subjectAltName",
                b"\x30\x07\x82\x05ok.de",
                [CA_FALSE, KEY_USAGE, CLIENT_AUTH],
            ),
            (
                "1.2.3.4",
                b"\x04\x01\x00",
                [CA_FALSE, KEY_USAGE, CLIENT_AUTH],
            ),
        ];
        for (name, der, expected) in exts {
            let cert = sign_csr_with(vec![extension(name, der)]);
            let values = ["Basic Constraints", "Key Usage", "Extended Key Usage"]
                .map(|name| extension_values(&cert, name).join("; "));
            assert_eq!(values, expected, "{name} {der:x?}");
        }
    }

    #[test]
    fn adds_no_defaults_for_ca() {
        // the extensions that IoT Edge requests for its CA certificate
        let key_usage = critical_extension("keyUsage", b"\x03\x02\x02\x84");
        let ca = || critical_extension("basicConstraints", b"\x30\x06\x01\x01\xff\x02\x01\x00");
        for (exts, expected) in [
            (
                vec![key_usage, ca()],
                vec!["critical Digital Signature, Certificate Sign"],
            ),
            (vec![ca()], vec![]),
        ] {
            let cert = try_sign_csr(csr_with(exts), crate::CaRights::Allow).unwrap();
            assert_eq!(
                extension_values(&cert, "Basic Constraints"),
                ["critical CA:TRUE, pathlen:0"]
            );
            assert_eq!(extension_values(&cert, "Key Usage"), expected);
            assert!(extension_values(&cert, "Extended Key Usage").is_empty());
        }
    }

    #[test]
    fn rejects_key_cert_sign_without_ca() {
        let key_cert_sign = || extension("keyUsage", b"\x03\x02\x02\x04");
        let ca_false = extension("basicConstraints", b"\x30\x00");
        for exts in [vec![key_cert_sign()], vec![key_cert_sign(), ca_false]] {
            match try_sign_csr(csr_with(exts), crate::CaRights::Allow) {
                Ok(cert) => panic!("no error, got: {}", cert_text(&cert)),
                Err(err) => assert!(err.to_string().contains("keyCertSign without"), "{err:#}"),
            }
        }
    }

    #[test]
    fn rejects_ca_rights_without_permission() {
        let ca = || critical_extension("basicConstraints", b"\x30\x03\x01\x01\xff");
        let digital_signature = extension("keyUsage", b"\x03\x02\x07\x80");
        let key_cert_sign = extension("keyUsage", b"\x03\x02\x02\x04");
        let crl_sign = extension("keyUsage", b"\x03\x02\x01\x02");
        let intermediate_csr = std::fs::read("test-data/intermediate-ca.csr").unwrap();

        for csr in [
            openssl::x509::X509Req::from_pem(&intermediate_csr).unwrap(),
            csr_with(vec![ca()]),
            csr_with(vec![ca(), digital_signature]),
            csr_with(vec![key_cert_sign]),
            csr_with(vec![crl_sign]),
        ] {
            match try_sign_csr(csr, crate::CaRights::Deny) {
                Ok(cert) => panic!("no error, got: {}", cert_text(&cert)),
                Err(err) => assert!(
                    err.to_string().contains("CSR requests CA rights"),
                    "{err:#}"
                ),
            }
        }
    }

    #[test]
    fn permission_for_ca_rights_adds_none() {
        let crl_sign = extension("keyUsage", b"\x03\x02\x01\x02");
        for (exts, key_usage) in [
            (vec![], "critical Digital Signature"),
            (vec![crl_sign], "CRL Sign"),
        ] {
            let cert = try_sign_csr(csr_with(exts), crate::CaRights::Allow).unwrap();
            assert_eq!(
                extension_values(&cert, "Basic Constraints"),
                ["critical CA:FALSE"]
            );
            assert_eq!(extension_values(&cert, "Key Usage"), [key_usage]);
        }
    }

    #[test]
    fn accepts_only_one_extension_request() {
        const EXT_REQ: &str = "1.2.840.113549.1.9.14";
        const MS_EXT_REQ: &str = "1.3.6.1.4.1.311.2.1.14";
        const MORE_THAN_ONE: &str = "more than one extension request";

        let usage = extension("keyUsage", b"\x03\x02\x07\x80").to_der().unwrap();
        let list = der(0x30, &[&usage]);
        let other = critical_extension("nameConstraints", b"\x30\x00");
        let other = der(0x30, &[&other.to_der().unwrap()]);
        let empty = der(0x30, &[]);
        let indefinite_length = [b"\x30\x80", &usage[..], b"\x00\x00"].concat();
        let utf8_password = attribute("1.2.840.113549.1.9.7", &[b"\x0c\x02pw"]);
        let ia5_password = attribute("1.2.840.113549.1.9.7", &[b"\x16\x02pw"]);
        let request = attribute(EXT_REQ, &[&list]);
        let ms_request = attribute(MS_EXT_REQ, &[&list]);

        for attributes in [
            vec![&request],
            vec![&ms_request],
            vec![&utf8_password, &request],
            vec![&request, &utf8_password],
            vec![&ia5_password, &request],
        ] {
            let cert =
                try_sign_csr(csr_with_attributes(&attributes), crate::CaRights::Deny).unwrap();
            let key_usage = extension_values(&cert, "Key Usage");
            assert_eq!(key_usage, ["Digital Signature"], "{attributes:02x?}");
        }

        for csr in [
            encode_csr(b"\x30\x00", b""),
            csr_with_attributes(&[&utf8_password]),
            csr_with_attributes(&[&attribute(EXT_REQ, &[&empty])]),
        ] {
            let cert = try_sign_csr(csr, crate::CaRights::Deny).unwrap();
            let usage = extension_values(&cert, "Extended Key Usage");
            assert_eq!(usage, ["critical TLS Web Client Authentication"]);
        }

        for (attributes, expected) in [
            (
                vec![&request, &attribute(EXT_REQ, &[&other])],
                MORE_THAN_ONE,
            ),
            (vec![&attribute(EXT_REQ, &[&list, &other])], MORE_THAN_ONE),
            (
                vec![&attribute(MS_EXT_REQ, &[&list, &other])],
                MORE_THAN_ONE,
            ),
            (
                vec![&request, &attribute(MS_EXT_REQ, &[&other])],
                MORE_THAN_ONE,
            ),
            (
                vec![&attribute(MS_EXT_REQ, &[&other]), &request],
                MORE_THAN_ONE,
            ),
            (
                vec![&request, &utf8_password, &attribute(EXT_REQ, &[&other])],
                MORE_THAN_ONE,
            ),
            (
                vec![
                    &attribute(EXT_REQ, &[&empty]),
                    &attribute(EXT_REQ, &[&other]),
                ],
                MORE_THAN_ONE,
            ),
            (
                vec![&attribute(EXT_REQ, &[]), &request],
                "extension request without a value",
            ),
            (
                vec![&attribute(EXT_REQ, &[&indefinite_length, &other])],
                "not valid DER",
            ),
        ] {
            match try_sign_csr(csr_with_attributes(&attributes), crate::CaRights::Deny) {
                Ok(cert) => panic!("no error '{expected}', got: {}", cert_text(&cert)),
                Err(err) => assert!(err.to_string().contains(expected), "{expected}: {err:#}"),
            }
        }
    }

    #[test]
    fn rejects_csr_with_indefinite_length() {
        let err = try_sign_csr(
            encode_csr(b"\x30\x80\x00\x00", b"\xa0\x00"),
            crate::CaRights::Deny,
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "CSR is not valid DER");
    }

    fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
        let content = parts.concat();
        let [high, low] = u16::try_from(content.len()).unwrap().to_be_bytes();
        let header = match content.len() {
            0..=0x7f => vec![tag, low],
            0x80..=0xff => vec![tag, 0x81, low],
            _ => vec![tag, 0x82, high, low],
        };
        [header, content].concat()
    }

    fn attribute(oid: &str, values: &[&[u8]]) -> Vec<u8> {
        let oid = openssl::asn1::Asn1Object::from_str(oid).unwrap();
        der(0x30, &[&der(0x06, &[oid.as_slice()]), &der(0x31, values)])
    }

    fn csr_with_attributes(attributes: &[&Vec<u8>]) -> openssl::x509::X509Req {
        let attributes: Vec<&[u8]> = attributes.iter().map(|attr| attr.as_slice()).collect();
        encode_csr(b"\x30\x00", &der(0xa0, &attributes))
    }

    /// `X509ReqBuilder` cannot add a second extension request attribute, so the
    /// CSR is encoded here. Its signature is not valid.
    fn encode_csr(subject: &[u8], attributes: &[u8]) -> openssl::x509::X509Req {
        let key = openssl::rsa::Rsa::generate(2048).unwrap();
        let version = b"\x02\x01\x00";
        let public_key = key.public_key_to_der().unwrap();
        let info = der(0x30, &[version, subject, &public_key, attributes]);
        let sha256_with_rsa = b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b\x05\x00";
        let csr = der(0x30, &[&info, sha256_with_rsa, b"\x03\x02\x00\x00"]);
        openssl::x509::X509Req::from_der(&csr).unwrap()
    }

    fn name(entries: &[(&str, &str)]) -> openssl::x509::X509Name {
        let mut name = openssl::x509::X509NameBuilder::new().unwrap();
        for (field, value) in entries {
            name.append_entry_by_text(field, value).unwrap();
        }
        name.build()
    }

    fn assert_rejected_subject(result: anyhow::Result<openssl::x509::X509>) {
        match result {
            Ok(cert) => panic!("no error, got: {}", cert_text(&cert)),
            Err(err) => assert!(
                err.to_string()
                    .contains("subject is the subject of a CA certificate"),
                "{err:#}"
            ),
        }
    }

    #[test]
    fn rejects_subject_of_ca() {
        let ca = test_ca();
        let root_subject = ca.ca_cert_stack[0].subject_name().to_owned().unwrap();
        let variant = name(&[
            ("C", "de"),
            ("ST", "BAVARIA"),
            ("L", "Nuernberg"),
            ("O", "conplement  AG"),
            ("OU", " TEST root CA"),
            ("CN", "test root ca "),
        ]);
        for subject in [&root_subject, &variant] {
            for ca_rights in [crate::CaRights::Deny, crate::CaRights::Allow] {
                assert_rejected_subject(try_sign_csr(csr_with_subject(subject, vec![]), ca_rights));
            }
        }
    }

    #[test]
    fn rejects_subject_of_any_ca_in_chain() {
        let ca_key = std::fs::read("test-data/intermediate-ca.key").unwrap();
        let mut ca_cert = std::fs::read("test-data/intermediate-ca.crt").unwrap();
        ca_cert.extend(std::fs::read("test-data/root-ca.crt").unwrap());
        let ca = crate::Crypto::new(&ca_key, &ca_cert).unwrap();
        let root_subject = ca.ca_cert_stack[1].subject_name();
        let csr = csr_with_subject(root_subject, vec![]);

        assert_rejected_subject(ca.create_cert(
            &csr.public_key().unwrap(),
            "",
            &Some(csr),
            1,
            crate::CaRights::Deny,
        ));
    }

    #[test]
    fn rejects_cn_that_gives_subject_of_ca() {
        let key = openssl::rsa::Rsa::generate(2048).unwrap();
        let subject = name(&[
            ("C", "DE"),
            ("ST", "BY"),
            ("O", "conplement AG"),
            ("CN", "Edge CA"),
        ]);
        let ca_cert = self_signed_ca(&key, &subject);
        let ca = crate::Crypto::new(&key.private_key_to_pem().unwrap(), &ca_cert).unwrap();
        let pub_key = csr_with(vec![]).public_key().unwrap();

        assert_rejected_subject(ca.create_cert(
            &pub_key,
            "Edge CA",
            &None,
            1,
            crate::CaRights::Deny,
        ));
        assert!(ca
            .create_cert(&pub_key, "Device", &None, 1, crate::CaRights::Deny)
            .is_ok());
    }

    #[test]
    fn rejects_fullwidth_cn_that_gives_subject_of_ca() {
        let ca = ca_with_subject(&name(&[
            ("C", "DE"),
            ("ST", "BY"),
            ("O", "conplement AG"),
            ("CN", "Edge CA"),
        ]));
        let pub_key = csr_with(vec![]).public_key().unwrap();

        assert_rejected_subject(ca.create_cert(
            &pub_key,
            "Ｅｄｇｅ ＣＡ",
            &None,
            1,
            crate::CaRights::Deny,
        ));
    }

    fn ca_with_subject(subject: &openssl::x509::X509NameRef) -> crate::Crypto {
        let key = openssl::rsa::Rsa::generate(2048).unwrap();
        let ca_cert = self_signed_ca(&key, subject);
        crate::Crypto::new(&key.private_key_to_pem().unwrap(), &ca_cert).unwrap()
    }

    fn try_sign_csr_by(
        ca: &crate::Crypto,
        csr: openssl::x509::X509Req,
    ) -> anyhow::Result<openssl::x509::X509> {
        ca.create_cert(
            &csr.public_key().unwrap(),
            "",
            &Some(csr),
            1,
            crate::CaRights::Allow,
        )
    }

    #[test]
    fn rejects_subject_of_ca_after_unicode_normalization() {
        let ca = ca_with_subject(&name(&[("O", "conplement AG"), ("CN", "Édge Office")]));
        for cn in [
            "Édge Ｏｆｆｉｃｅ",
            "Édge Oﬃce",
            "édge office",
            "E\u{301}dge Office",
            " Édge  Ｏｆｆｉｃｅ",
            "É\u{200B}dge Of\u{AD}fice\u{FEFF}",
            "Édge 𝐎ffice",
        ] {
            let subject = name(&[("O", "conplement AG"), ("CN", cn)]);
            assert_rejected_subject(try_sign_csr_by(&ca, csr_with_subject(&subject, vec![])));
        }
    }

    #[test]
    fn rejects_subject_of_ca_after_lowercase() {
        for (ca_cn, cn) in [("ǰ CA", "J\u{30C} CA"), ("ΟΔΟΣ", "οδοσ"), ("οδος", "ΟΔΟΣ")]
        {
            let ca = ca_with_subject(&name(&[("CN", ca_cn)]));
            let subject = name(&[("CN", cn)]);
            assert_rejected_subject(try_sign_csr_by(&ca, csr_with_subject(&subject, vec![])));
        }
    }

    #[test]
    fn handles_value_that_is_no_string() {
        let unique_id = |cn| {
            let mut name = openssl::x509::X509NameBuilder::new().unwrap();
            name.append_entry_by_nid_with_type(
                openssl::nid::Nid::X500UNIQUEIDENTIFIER,
                "id",
                openssl::asn1::Asn1Type::BIT_STRING,
            )
            .unwrap();
            name.append_entry_by_text("CN", cn).unwrap();
            name.build()
        };
        let ca = ca_with_subject(&unique_id("Edge CA"));
        let subject = unique_id("Ｅｄｇｅ ＣＡ");
        assert_rejected_subject(try_sign_csr_by(&ca, csr_with_subject(&subject, vec![])));
        let subject = unique_id("Device");
        assert!(try_sign_csr_by(&ca, csr_with_subject(&subject, vec![])).is_ok());
    }

    #[test]
    fn accepts_non_ascii_subject_that_differs_from_ca() {
        let ca = ca_with_subject(&name(&[("O", "conplement AG"), ("CN", "Édge Office")]));
        for subject in [
            name(&[("O", "conplement AG"), ("CN", "Èdge Office")]),
            name(&[("O", "conplement AG"), ("CN", "Édge Office 2")]),
            name(&[("CN", "Édge Office"), ("O", "conplement AG")]),
            name(&[("OU", "conplement AG"), ("CN", "Édge Office")]),
            name(&[("CN", "Édge Office")]),
        ] {
            let cert = try_sign_csr_by(&ca, csr_with_subject(&subject, vec![])).unwrap();
            assert_eq!(
                cert.subject_name().to_der().unwrap(),
                subject.to_der().unwrap()
            );
        }
    }

    #[test]
    fn accepts_subject_that_differs_from_ca() {
        let subject = name(&[
            ("C", "DE"),
            ("ST", "Bavaria"),
            ("L", "Nuernberg"),
            ("O", "conplement AG"),
            ("OU", "TEST Root CA"),
            ("CN", "TEST Device"),
        ]);
        let cert = try_sign_csr(csr_with_subject(&subject, vec![]), crate::CaRights::Deny).unwrap();
        assert_eq!(
            cert.subject_name().to_der().unwrap(),
            subject.to_der().unwrap()
        );
    }

    #[test]
    fn creates_certs_with_different_positive_serial_numbers() {
        let certs = [sign_csr_with(vec![]), sign_csr_with(vec![])];
        let serials = certs.map(|cert| cert.serial_number().to_bn().unwrap());
        for serial in &serials {
            assert!(!serial.is_negative(), "{serial}");
            assert_eq!(serial.num_bits(), 159, "{serial}");
        }
        assert_ne!(serials[0], serials[1]);
    }

    #[test]
    fn rejects_ca_without_certificate() {
        let ca_key = std::fs::read("test-data/root-ca.key").unwrap();
        let err = crate::Crypto::new(&ca_key, b"no certificate here")
            .err()
            .unwrap();
        assert_eq!(err.to_string(), "no CA certificate found");
    }

    #[test]
    fn rejects_small_ca_key() {
        let ca_key = rsa_key(1024).private_key_to_pem_pkcs8().unwrap();
        let ca_cert = std::fs::read("test-data/root-ca.crt").unwrap();
        let err = crate::Crypto::new(&ca_key, &ca_cert).err().unwrap();
        assert_eq!(
            format!("{err:#}"),
            "CA key is too small: RSA key has 1024 bits, the minimum is 2048"
        );
    }

    fn ca_chain_error(ca_cert: &[u8]) -> String {
        let ca_key = std::fs::read("test-data/root-ca.key").unwrap();
        format!("{:#}", crate::Crypto::new(&ca_key, ca_cert).err().unwrap())
    }

    #[test]
    fn rejects_small_key_in_ca_certificate() {
        let small_root = create_cert_from_scatch(&openssl::rsa::Rsa::generate(1024).unwrap());
        assert_eq!(
            ca_chain_error(&small_root),
            "CA certificate 1 key is too small: RSA key has 1024 bits, the minimum is 2048"
        );
    }

    #[test]
    fn rejects_small_key_in_any_ca_certificate_of_chain() {
        let mut ca_cert = std::fs::read("test-data/intermediate-ca.crt").unwrap();
        ca_cert.extend(create_cert_from_scatch(
            &openssl::rsa::Rsa::generate(1024).unwrap(),
        ));
        assert_eq!(
            ca_chain_error(&ca_cert),
            "CA certificate 2 key is too small: RSA key has 1024 bits, the minimum is 2048"
        );
    }

    fn public_key(
        key: &openssl::pkey::PKey<openssl::pkey::Private>,
    ) -> openssl::pkey::PKey<openssl::pkey::Public> {
        openssl::pkey::PKey::public_key_from_der(&key.public_key_to_der().unwrap()).unwrap()
    }

    fn rsa_key(bits: u32) -> openssl::pkey::PKey<openssl::pkey::Private> {
        openssl::pkey::PKey::from_rsa(openssl::rsa::Rsa::generate(bits).unwrap()).unwrap()
    }

    fn rsa_pss_key(bits: u32) -> openssl::pkey::PKey<openssl::pkey::Private> {
        let mut ctx = openssl::pkey_ctx::PkeyCtx::new_id(openssl::pkey::Id::RSA_PSS).unwrap();
        ctx.keygen_init().unwrap();
        ctx.set_rsa_keygen_bits(bits).unwrap();
        ctx.keygen().unwrap()
    }

    fn ec_key(curve: openssl::nid::Nid) -> openssl::pkey::PKey<openssl::pkey::Private> {
        let group = openssl::ec::EcGroup::from_curve_name(curve).unwrap();
        openssl::pkey::PKey::from_ec_key(openssl::ec::EcKey::generate(&group).unwrap()).unwrap()
    }

    fn try_sign_key(
        key: &openssl::pkey::PKey<openssl::pkey::Private>,
    ) -> anyhow::Result<openssl::x509::X509> {
        test_ca().create_cert(
            &public_key(key),
            "TEST Device",
            &None,
            1,
            crate::CaRights::Deny,
        )
    }

    fn key_error(key: &openssl::pkey::PKey<openssl::pkey::Private>) -> String {
        try_sign_key(key).unwrap_err().to_string()
    }

    #[test]
    fn rejects_small_rsa_keys() {
        assert_eq!(
            key_error(&rsa_key(1024)),
            "RSA key has 1024 bits, the minimum is 2048"
        );
        assert_eq!(
            key_error(&rsa_key(2047)),
            "RSA key has 2047 bits, the minimum is 2048"
        );
        assert_eq!(
            key_error(&rsa_pss_key(2047)),
            "RSA key has 2047 bits, the minimum is 2048"
        );
    }

    #[test]
    fn rejects_small_ec_keys() {
        assert_eq!(
            key_error(&ec_key(openssl::nid::Nid::X9_62_PRIME192V1)),
            "key has 80 security bits, the minimum is 128"
        );
        assert_eq!(
            key_error(&ec_key(openssl::nid::Nid::SECP224R1)),
            "key has 112 security bits, the minimum is 128"
        );
    }

    #[test]
    fn accepts_keys_with_the_minimum_size() {
        for key in [
            rsa_key(2048),
            rsa_pss_key(2048),
            ec_key(openssl::nid::Nid::X9_62_PRIME256V1),
            openssl::pkey::PKey::generate_ed25519().unwrap(),
        ] {
            let cert = try_sign_key(&key).unwrap();
            assert!(cert.public_key().unwrap().public_eq(&key));
        }
    }

    #[test]
    fn checks_the_given_key_and_not_the_key_of_the_csr() {
        let err = test_ca()
            .create_cert(
                &public_key(&rsa_key(1024)),
                "",
                &Some(csr_with(vec![])),
                1,
                crate::CaRights::Deny,
            )
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "RSA key has 1024 bits, the minimum is 2048"
        );
    }
}
