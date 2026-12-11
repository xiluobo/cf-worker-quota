# IP library

- `cloudflare.txt`: Cloudflare official preferred entry IPs, one `host:port#CC` per line.
- `proxyip.txt`: optional third-party reverse-proxy fallback egress (`proxyip` / `proxyip_backup`).

Edit a file, commit it, then run **Actions → Replace Worker IPs → Run workflow**.
The workflow validates and deduplicates the list before making one Cloudflare settings PATCH.
It does not speed-test from GitHub's non-China runners.

## Sharding

Cloudflare limits one plain-text variable to roughly 5 KB, so the node list
is packed automatically into `NODES`, `NODES_2`, … `NODES_32`, in that order.
Each shard holds at most **4,500 UTF-8 bytes** (joining commas included),
leaving margin under the limit, and a node entry is never split across
shards. You only maintain `cloudflare.txt`; never edit the shard variables
by hand.

One PATCH writes every shard the current list needs and deletes any stale
`NODES_2`…`NODES_32` left over from a longer list, while secrets are
inherited and the D1 binding and other variables are preserved. The result
is read back and verified. A list needing more than 32 shards fails during
validation, before any Cloudflare call.
