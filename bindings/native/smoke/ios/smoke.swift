// A 1 MiB archive backs up to the host server and reads back byte for byte.
import Foundation
import VssClient

func slice(_ bytes: [UInt8]) -> VssSlice {
    let p = UnsafeMutablePointer<UInt8>.allocate(capacity: max(bytes.count, 1))
    p.initialize(from: bytes, count: bytes.count)
    return VssSlice(ptr: p, len: bytes.count)
}
func text(_ s: String) -> VssSlice { slice(Array(s.utf8)) }

let dir = CommandLine.arguments[1]
let archive = dir + "/smoke.archive"
let out = dir + "/smoke.out"
let payload = Data((0..<(1 << 20)).map { UInt8(truncatingIfNeeded: $0 &* 31) })
try payload.write(to: URL(fileURLWithPath: archive))

var key = [UInt8](repeating: 0, count: 32)
key[31] = 2
var enc = [UInt8](repeating: 0, count: 32)
enc[31] = 3
var config = VssConfig(
    server_url: text("http://127.0.0.1:8080/vss"), store_id: text("ios"),
    signing_key: slice(key), encryption_key: slice(enc), fingerprint: text("73c5da0a"), network: text("regtest"), allow_plain_http: 0,
    post: nil, post_ctx: nil)

let prepared = vss_prepare(&config, 0, slice([]), text(archive))
precondition(vss_code(prepared) == 0, "prepare")
let sent = vss_commit(prepared)
precondition(vss_code(sent) == 0, "commit")
vss_free(sent)
vss_free(prepared)

let read = vss_read(&config, text(out))
precondition(vss_code(read) == 0 && vss_version(read) == 1, "read")
vss_free(read)
let restored = try Data(contentsOf: URL(fileURLWithPath: out))
precondition(restored == payload, "payload")
print("swift smoke ok")
