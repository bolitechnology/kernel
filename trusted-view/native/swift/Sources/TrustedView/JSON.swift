// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation

/// A JSON value. Numbers are integers only: the signed formats carry amounts as strings, and a fractional
/// number in a request makes the request unreadable rather than being rounded.
public indirect enum JSONValue: Equatable {
    case null
    case bool(Bool)
    case int(Int64)
    case string(String)
    case array([JSONValue])
    case object([String: JSONValue])

    public subscript(key: String) -> JSONValue? {
        if case .object(let o) = self { return o[key] }
        return nil
    }
    public var stringValue: String? { if case .string(let s) = self { return s }; return nil }
}

public struct JSONError: Error, Equatable { public let message: String }

public enum JSONParser {
    public static func parse(_ text: String) throws -> JSONValue {
        var p = Cursor(Array(text.unicodeScalars))
        let v = try p.value(depth: 0)
        p.skip()
        if p.i != p.s.count { throw JSONError(message: "trailing data") }
        return v
    }

    struct Cursor {
        let s: [Unicode.Scalar]
        var i = 0
        init(_ s: [Unicode.Scalar]) { self.s = s }
        mutating func skip() { while i < s.count, s[i] == " " || s[i] == "\n" || s[i] == "\r" || s[i] == "\t" { i += 1 } }
        mutating func expect(_ c: Unicode.Scalar) throws { skip(); guard i < s.count, s[i] == c else { throw JSONError(message: "expected \(c)") }; i += 1 }
        mutating func literal(_ w: String) throws { for c in w.unicodeScalars { guard i < s.count, s[i] == c else { throw JSONError(message: "bad literal") }; i += 1 } }

        mutating func value(depth: Int) throws -> JSONValue {
            if depth > 64 { throw JSONError(message: "too deep") }
            skip()
            guard i < s.count else { throw JSONError(message: "unexpected end") }
            switch s[i] {
            case "n": try literal("null"); return .null
            case "t": try literal("true"); return .bool(true)
            case "f": try literal("false"); return .bool(false)
            case "\"": return .string(try string())
            case "[":
                i += 1; var out: [JSONValue] = []
                skip()
                if i < s.count, s[i] == "]" { i += 1; return .array(out) }
                while true {
                    out.append(try value(depth: depth + 1)); skip()
                    guard i < s.count else { throw JSONError(message: "unexpected end") }
                    if s[i] == "," { i += 1; continue }
                    if s[i] == "]" { i += 1; return .array(out) }
                    throw JSONError(message: "bad array")
                }
            case "{":
                i += 1; var out: [String: JSONValue] = [:]
                skip()
                if i < s.count, s[i] == "}" { i += 1; return .object(out) }
                while true {
                    skip(); let k = try string(); try expect(":")
                    if out[k] != nil { throw JSONError(message: "duplicate key") }
                    out[k] = try value(depth: depth + 1); skip()
                    guard i < s.count else { throw JSONError(message: "unexpected end") }
                    if s[i] == "," { i += 1; continue }
                    if s[i] == "}" { i += 1; return .object(out) }
                    throw JSONError(message: "bad object")
                }
            default: return try number()
            }
        }

        mutating func number() throws -> JSONValue {
            let start = i
            if i < s.count, s[i] == "-" { i += 1 }
            while i < s.count, s[i].value >= 48, s[i].value <= 57 { i += 1 }
            if i < s.count, s[i] == "." || s[i] == "e" || s[i] == "E" { throw JSONError(message: "non-integer numbers are not accepted") }
            let text = String(String.UnicodeScalarView(s[start..<i]))
            let digits = text.hasPrefix("-") ? String(text.dropFirst()) : text
            guard let n = Int64(text), !digits.isEmpty, !(digits.hasPrefix("0") && digits.count > 1) else { throw JSONError(message: "bad number") }
            return .int(n)
        }

        mutating func string() throws -> String {
            guard i < s.count, s[i] == "\"" else { throw JSONError(message: "expected string") }
            i += 1
            var out = String.UnicodeScalarView()
            while i < s.count {
                let c = s[i]; i += 1
                if c == "\"" { return String(out) }
                if c.value < 0x20 { throw JSONError(message: "control character in string") }
                if c != "\\" { out.append(c); continue }
                guard i < s.count else { break }
                let e = s[i]; i += 1
                switch e {
                case "\"", "\\", "/": out.append(e)
                case "b": out.append("\u{8}")
                case "f": out.append("\u{c}")
                case "n": out.append("\n")
                case "r": out.append("\r")
                case "t": out.append("\t")
                case "u":
                    var cu = try hex4()
                    if cu >= 0xD800, cu < 0xDC00 {
                        guard i + 1 < s.count, s[i] == "\\", s[i + 1] == "u" else { throw JSONError(message: "lone surrogate") }
                        i += 2
                        let lo = try hex4()
                        guard lo >= 0xDC00, lo < 0xE000 else { throw JSONError(message: "lone surrogate") }
                        cu = 0x10000 + ((cu - 0xD800) << 10) + (lo - 0xDC00)
                    } else if cu >= 0xDC00, cu < 0xE000 { throw JSONError(message: "lone surrogate") }
                    guard let u = Unicode.Scalar(cu) else { throw JSONError(message: "bad escape") }
                    out.append(u)
                default: throw JSONError(message: "bad escape")
                }
            }
            throw JSONError(message: "unterminated string")
        }

        mutating func hex4() throws -> UInt32 {
            guard i + 4 <= s.count else { throw JSONError(message: "bad escape") }
            var v: UInt32 = 0
            for _ in 0..<4 {
                guard let d = Character(s[i]).hexDigitValue else { throw JSONError(message: "bad escape") }
                v = v * 16 + UInt32(d); i += 1
            }
            return v
        }
    }
}
