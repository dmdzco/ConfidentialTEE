// TestPKI.swift — a throwaway certificate authority and Confidential Space token signer. The RSA keys
// are made in memory for each run and never stored.
import CryptoKit
import Foundation
import Security

private enum DER {
    static func tlv(_ tag: UInt8, _ body: Data) -> Data {
        var length = Data()
        if body.count < 128 {
            length.append(UInt8(body.count))
        } else {
            let big = withUnsafeBytes(of: UInt32(body.count).bigEndian) { Data($0.drop { $0 == 0 }) }
            length.append(0x80 | UInt8(big.count))
            length += big
        }
        return Data([tag]) + length + body
    }

    static func seq(_ parts: Data...) -> Data { tlv(0x30, parts.reduce(Data(), +)) }
    static func set(_ body: Data) -> Data { tlv(0x31, body) }
    static func oid(_ body: [UInt8]) -> Data { tlv(0x06, Data(body)) }
    static func bits(_ body: Data) -> Data { tlv(0x03, Data([0]) + body) }
    static func octets(_ body: Data) -> Data { tlv(0x04, body) }
    static func int(_ value: UInt8) -> Data { tlv(0x02, Data([value])) }
    static func utcTime(_ text: String) -> Data { tlv(0x17, Data(text.utf8)) }
    static let null = Data([5, 0])
    static let yes = Data([1, 1, 0xff])
}

struct RSAKey: @unchecked Sendable {
    let key: SecKey

    init() throws {
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: 2048,
            kSecPrivateKeyAttrs: [kSecAttrIsPermanent: false] as [CFString: Any],
        ]
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, nil) else {
            throw FixtureError("RSA key")
        }
        self.key = key
    }

    func sign(_ message: Data) throws -> Data {
        let algorithm = SecKeyAlgorithm.rsaSignatureMessagePKCS1v15SHA256
        guard let signature = SecKeyCreateSignature(key, algorithm, message as CFData, nil) else {
            throw FixtureError("RSA signature")
        }
        return signature as Data
    }

    fileprivate func spki() throws -> Data {
        guard let pub = SecKeyCopyPublicKey(key), let raw = SecKeyCopyExternalRepresentation(pub, nil) else {
            throw FixtureError("RSA public key")
        }
        let rsaEncryption = DER.oid([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1])
        return DER.seq(DER.seq(rsaEncryption, DER.null), DER.bits(raw as Data))
    }
}

struct TestPKI: Sendable {
    let rootDER, leafDER: Data
    private let leafKey: RSAKey

    static let shared = Result { try TestPKI() }

    init() throws {
        let rootKey = try RSAKey()
        leafKey = try RSAKey()
        let basicConstraints = DER.seq(
            DER.oid([0x55, 0x1d, 0x13]), DER.yes, DER.octets(DER.seq(DER.yes)))
        let tcgEkCert = DER.oid([0x67, 0x81, 0x05, 0x08, 0x01])
        let extendedUsage = DER.seq(DER.oid([0x55, 0x1d, 0x25]), DER.octets(DER.seq(tcgEkCert)))
        rootDER = try Self.certificate(
            1, "Test CS Root", rootKey, ("250101000000Z", "350101000000Z"), basicConstraints, by: rootKey)
        leafDER = try Self.certificate(
            2, "Test CS Leaf", leafKey, ("260101000000Z", "280101000000Z"), extendedUsage, by: rootKey)
    }

    private static func certificate(
        _ serial: UInt8, _ name: String, _ key: RSAKey, _ validity: (String, String), _ ext: Data,
        by issuer: RSAKey
    ) throws -> Data {
        func dn(_ name: String) -> Data {
            DER.seq(DER.set(DER.seq(DER.oid([0x55, 4, 3]), DER.tlv(0x0c, Data(name.utf8)))))
        }
        let algorithm = DER.seq(DER.oid([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 0x0b]), DER.null)
        let body = DER.seq(
            DER.tlv(0xa0, DER.int(2)), DER.int(serial), algorithm, dn("Test CS Root"),
            DER.seq(DER.utcTime(validity.0), DER.utcTime(validity.1)), dn(name), try key.spki(),
            DER.tlv(0xa3, DER.seq(ext)))
        return DER.seq(body, algorithm, DER.bits(try issuer.sign(body)))
    }

    func jwt(_ claims: J) throws -> String {
        func b64url(_ data: Data) -> String {
            data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
        }
        let header = J.obj(["alg": .str("RS256"), "x5c": .list([.b64(leafDER)])])
        let signed = "\(b64url(header.data)).\(b64url(claims.data))"
        return "\(signed).\(b64url(try leafKey.sign(Data(signed.utf8))))"
    }
}
