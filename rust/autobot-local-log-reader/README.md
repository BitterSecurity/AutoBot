# AutoBot local log reader

This standalone Rust crate reads a bounded page from a file handle opened and authorized by its caller. `begin(&file)` creates a cursor for that file; `read_page(&mut file, &cursor, limit)` returns complete UTF-8 lines and their start byte offsets. The caller stores `Page.next`, chooses when to read again and handles `FileChanged` or `Truncated` explicitly. A partial final line stays at the cursor until it ends with a newline.

The reader returns at most 128 lines, one mebibyte per line and two mebibytes of raw line bytes per page. It does not follow paths, watch directories, normalize content, trust source claims or launch a service. The line and `file_instance_id` can later be supplied to the separately proposed `autobot-local-telemetry` normalizer; that integration has not been verified here.
