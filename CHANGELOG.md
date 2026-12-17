# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.6] Q4 2026
- return an error for a CSR with a critical extension that is not supported, e.g. name constraints, or with a critical subject alternative name without a supported name; these extensions were left out of the certificate before

## [0.5.5] Q4 2026
- return an error for a CSR with an unsupported extended key usage, e.g. a custom OID; it was left out of the certificate before

## [0.5.4] Q4 2026
- return an error for a CSR with an invalid DNS name in the subject alternative name; only ASCII host names are accepted, also with `*` as the complete first label; a name whose last label has only digits, e.g. an IPv4 address, is invalid

## [0.5.3] Q4 2026
- `Crypto::create_cert`: use a random serial number; every certificate had the serial number 1 before
- removed `pathlen:0` from the default extensions; it is only allowed in CA certificates, and `openssl verify -x509_strict` rejected the device certificates

## [0.5.2] Q4 2026
- return an error for a CSR with an extension that cannot be parsed; the certificate was issued without this extension or with the default extensions before
- return an error for a CSR with an undecodable name or an IP address of invalid length in the subject alternative name
- return an error for a CSR with an empty key usage, extended key usage or subject alternative name

## [0.5.1] Q4 2026
- updated dependencies and removed the unused ones (`der`, `der-parser`, `openssl-sys`)
- return an error for a CSR with the extended key usage `anyExtendedKeyUsage` or `OCSPSigning`; the first one caused a panic before
- a CSR without extensions now gets the default extensions
- `Crypto::new`: return an error if the input has no CA certificate
- omit the subject alternative name if the CSR has no supported name in it
- removed the CRL verify flags; they had no effect

## [0.5.0] Q1 2025
  Read extensions from CSR and use these in the generated certificate, except enforcing pathlen:0
  Switch back to openssl main

## [0.4.1] Q3 2023
- fixed code format warnings
- fixed lint warnings

## [0.4.0] Q2 2023
- improved ergonomics of csr handling interface.

## [0.3.0] Q3 2022
- renamed to omnect

## [0.2.0] Q3 2022
- added methods to create a certificate signed request (csr, pkcs#10) from a given client certificate, key pair

## [0.1.3] Q2 2022
- be verbose if certificate verification fails

## [0.1.2] Q2 2022
- fixed verification of newly generated certificates; now it respects ca depth > 1

## [0.1.1] Q1 2022
- `Crypto::create_cert`: verify the new generated certificate against the ca
  chain<br>
  (we could generate a new certificate via a faulty chain before, where the
  issued certificate could not be verified against the ca chain)

## [0.1.0] Q1 2022

Initial Version

- interface to generate new certificate and key pair
- interface to generate new certificate for a given public key
