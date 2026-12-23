const std = @import("std");
const mnemonic = @import("mnemonic.zig");
const sol = @import("sol.zig");

const Blake2b512 = std.crypto.hash.blake2.Blake2b512;
const Blake2b40 = std.crypto.hash.blake2.Blake2b(40);
const Edwards25519 = std.crypto.ecc.Edwards25519;

const HARDENED: u32 = 0x8000_0000;
const ALPHABET = "13456789abcdefghijkmnopqrstuwxyz";

/// Length of a `nano_` address.
pub const ADDRESS_LEN = 65;

/// Nano public key for a private key. Nano signs with ed25519, but hashes the
/// private key with BLAKE2b-512 where RFC 8032 uses SHA-512.
pub fn publicKey(private_key: [32]u8) ![32]u8 {
    var h: [64]u8 = undefined;
    Blake2b512.hash(&private_key, &h, .{});
    const point = try Edwards25519.basePoint.clampedMul(h[0..32].*);
    return point.toBytes();
}

/// `nano_` address for a public key: the key as 52 base32 characters (with 4
/// leading zero bits), then the reversed 5-byte BLAKE2b checksum as 8 more.
pub fn encodeAddress(public_key: [32]u8) [ADDRESS_LEN]u8 {
    var out: [ADDRESS_LEN]u8 = undefined;
    @memcpy(out[0..5], "nano_");

    const key: u260 = std.mem.readInt(u256, &public_key, .big);
    var i: usize = 0;
    while (i < 52) : (i += 1) {
        const shift: u9 = @intCast(255 - 5 * i);
        out[5 + i] = ALPHABET[@as(u5, @truncate(key >> shift))];
    }

    var digest: [5]u8 = undefined;
    Blake2b40.hash(&public_key, &digest, .{});
    std.mem.reverse(u8, &digest);
    const check: u40 = std.mem.readInt(u40, &digest, .big);
    i = 0;
    while (i < 8) : (i += 1) {
        const shift: u6 = @intCast(35 - 5 * i);
        out[57 + i] = ALPHABET[@as(u5, @truncate(check >> shift))];
    }
    return out;
}

/// Nano private key at `m/44'/165'/{index}'` (SLIP-0010 ed25519), the path
/// BIP-39 Nano wallets use. `index` is the unhardened account number; it is a
/// `u31` so that, e.g., 0 and 0x80000000 cannot name the same hardened child.
pub fn privateKey(seed: [64]u8, index: u31) [32]u8 {
    const path = [_]u32{ 44 | HARDENED, 165 | HARDENED, @as(u32, index) | HARDENED };
    return sol.slip10(&seed, &path);
}

/// Nano address at `m/44'/165'/{index}'`.
pub fn address(seed: [64]u8, index: u31) ![ADDRESS_LEN]u8 {
    return encodeAddress(try publicKey(privateKey(seed, index)));
}

test "nano address encoding (genesis account)" {
    var pk: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&pk, "e89208dd038fbb269987689621d52292ae9c35941a7484756ecced92a65093ba");
    const addr = encodeAddress(pk);
    try std.testing.expectEqualStrings("nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3", &addr);
}

test "nano bip39 vector m/44'/165'/0'" {
    const words = [_][]const u8{
        "edge",     "defense", "waste", "choose", "enrich", "upon",
        "flee",     "junk",    "siren", "film",   "clown",  "finish",
        "luggage",  "leader",  "kid",   "quick",  "brick",  "print",
        "evidence", "swap",    "drill", "paddle", "truly",  "occur",
    };
    const seed = try mnemonic.toSeed(&words, "some password");
    const key = privateKey(seed, 0);
    try std.testing.expectEqualStrings(
        "3be4fc2ef3f3b7374e6fc4fb6e7bb153f8a2998b3b3dab50853eabe128024143",
        &std.fmt.bytesToHex(key, .lower),
    );
    const pub_key = try publicKey(key);
    try std.testing.expectEqualStrings(
        "5b65b0e8173ee0802c2c3e6c9080d1a16b06de1176c938a924f58670904e82c4",
        &std.fmt.bytesToHex(pub_key, .lower),
    );
    const addr = try address(seed, 0);
    try std.testing.expectEqualStrings("nano_1pu7p5n3ghq1i1p4rhmek41f5add1uh34xpb94nkbxe8g4a6x1p69emk8y1d", &addr);
}

test "nano abandon m/44'/165'/{0,1}'" {
    const words = [_][]const u8{
        "abandon", "abandon", "abandon", "abandon",
        "abandon", "abandon", "abandon", "abandon",
        "abandon", "abandon", "abandon", "about",
    };
    const seed = try mnemonic.toSeed(&words, "");
    const a0 = try address(seed, 0);
    try std.testing.expectEqualStrings("nano_1p6hocygi1pzjidi3hho3wn85qiw3ykapg7khu9b45dwf7momgqoytn1c1jz", &a0);
    const a1 = try address(seed, 1);
    try std.testing.expectEqualStrings("nano_3azjx8batwxj4edfsc3jzkh7sf1dga8e1cdwtw7w3dh6jkm5dbm1ickbuaic", &a1);
    // the largest account index is still accepted
    _ = try address(seed, std.math.maxInt(u31));
}
