// A 1 MiB archive backs up to the host server and reads back byte for byte.
import Foundation
import RgbVss

func slice(_ bytes: [UInt8]) -> RvssSlice {
    let p = UnsafeMutablePointer<UInt8>.allocate(capacity: max(bytes.count, 1))
    p.initialize(from: bytes, count: bytes.count)
    return RvssSlice(ptr: p, len: bytes.count)
}
func text(_ s: String) -> RvssSlice { slice(Array(s.utf8)) }

let dir = CommandLine.arguments[1]
let archive = dir + "/smoke.archive"
let out = dir + "/smoke.out"
let payload = Data((0..<(1 << 20)).map { UInt8(truncatingIfNeeded: $0 &* 31) })
try payload.write(to: URL(fileURLWithPath: archive))

var key = [UInt8](repeating: 0, count: 32)
key[31] = 2
var config = RvssConfig(
    server_url: text("http://127.0.0.1:8080/vss"), store_id: text("ios"),
    signing_key: slice(key), fingerprint: text("73c5da0a"), network: text("regtest"))

let prepared = rvss_prepare(&config, 0, slice([]), text(archive))
precondition(rvss_code(prepared) == 0, "prepare")
let sent = rvss_commit(prepared)
precondition(rvss_code(sent) == 0, "commit")
rvss_free(sent)
rvss_free(prepared)

let read = rvss_read(&config, text(out))
precondition(rvss_code(read) == 0 && rvss_version(read) == 1, "read")
rvss_free(read)
let restored = try Data(contentsOf: URL(fileURLWithPath: out))
precondition(restored == payload, "payload")
print("swift smoke ok")
