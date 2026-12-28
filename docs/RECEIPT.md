# The Open Watch receipt

Every field on a receipt except `answer` is a public chain fact anyone can read again. `answer` is the fixed rule applied to those facts.

`receipt_version`: The number 1 identifies this receipt format.

`kind`: This says whether the read is a check, a pre-change read, or an after-the-fact read.

`tool.name`: This is `openwatch`, the tool that made the receipt.

`tool.version`: This is the version of the tool that made the receipt.

`tool.check`: This is the fixed identifier of the check that ran; the key check writes `check-1`.

`subject.chain`: Use the supported lowercase network name matching `subject.chain_id`, or `custom` with any positive network number.

`subject.chain_id`: This is the network number returned by the chain.

`subject.address`: This is the lowercase contract address that was checked.

`read_at.utc`: This is the UTC time of the read in ISO 8601 form ending in Z.

`read_at.block`: This is the block number returned for the read, or 0 only when the answer is GRAY.

`read_at.rpc_host`: This is only the host name of the RPC that answered, never its full URL.

`code.is_proxy`: This says whether the address uses a proxy.

`code.proxy_kind`: This is eip1967, uups, beacon, compound, minimal, zeppelinos, unrecognized, delegated, or none. Delegated means the checked address is an EIP-7702 delegated plain key, not a proxy.

`code.implementation`: This is the implementation address when a proxy points to one, or null.

`code.implementation_code_sha256`: This is the sha256 fingerprint of the implementation code, or null when there is no implementation address.

`code.proxy_code_sha256`: This is the sha256 fingerprint of the code at the checked address, or null only when the answer is GRAY.

`code.verified`: This says yes, no, or unknown for public source verification. It is read from the explorer at the time of the run and is not pinned to the block.

`control.admin`: This is the proxy admin or the answer from `admin()`, or null.

`control.path`: This lists the primary control addresses followed in order and ends at the controller. Secondary, nested, and pending addresses are not added to this path; `control.decided_by` names the one that mattered to the final color.

`control.controller`: This is the last address in the control path, or null when there is no controller.

`control.pending`: This is a pending admin or owner address that could take control, the current controller on a UUPS owner or beacon admin secondary path, or null.

`control.decided_by`: This is the secondary controller, pending address, or nested proxy address whose assessment made the final color worse, or null when the primary controller decided the color.

`control.kind`: This says whether the controller is one key, a multisig, a timelock, none, or unknown.

`control.signers_required`: This is the number of multisig approvals required, or null.

`control.signers_total`: This is the total number of multisig signers, or null.

`control.delay_seconds`: This is the waiting period in seconds, or null.

`answer.color`: This is the RED, YELLOW, GREEN, or GRAY result of the fixed check rules.

`answer.sentence`: This is the fixed plain-English sentence for the result.

`signature`: The key check writes `null`. The signing tool can attach a wallet or Safe signature.

`signature.scheme`: Use `eip191` for a single wallet or `eip1271` for a Safe.

`signature.signer`: This is the lowercase wallet or Safe address.

`signature.value`: A wallet signature has `0x` followed by 130 hexadecimal characters. A Safe signature can contain more bytes, with two hexadecimal characters per byte, or be empty for on-chain approval.

`receipt_id()`: This reproducible chain-state identifier is sha256 over canonical JSON containing the subject network number and address, `control`, and `code` without the user-supplied chain label or the explorer-only `verified` field.

## What the team signs

Your team can [sign one bundle](BUNDLE.md) for up to 20 receipts while the record checks each contract separately.

The key check leaves `signature` empty. Review the receipt, then run `python3 -m openwatch.sign receipt.json`. The first line is the exact text to sign. It starts with `Open Watch receipt v1` followed by a space and a SHA-256 fingerprint.

The fingerprint covers the whole receipt except the signature itself. Open Watch sets `signature` to `null`, sorts the JSON keys, removes spaces between fields and hashes the UTF-8 text. Changing the kind, block, date or answer after signing invalidates the signature. The watcher uses `receipt_id()` separately so a new block alone does not count as a change.

For a single wallet, use its "sign message" feature. This is the `eip191` format described above. Paste the wallet address and returned signature into `python3 -m openwatch.sign receipt.json --signer ADDRESS --signature SIGNATURE`.

For a Safe, use the Safe address in place of `SAFE`. No hosted Safe service is needed. You can [practice with your Safe](../README.md#practice-with-your-safe) first. A practice signature is never posted and never earns a badge.

1. Each signing owner reviews `receipt.json` and runs `python3 -m openwatch.sign receipt.json --safe SAFE --typed-data message.json` to write the typed data and print the Safe message hash.
2. Find the path of your owner account, then run `cast wallet address --ledger --mnemonic-derivation-path "PATH"` on your own machine. It must print your owner address. If it does not, stop. Then run `cast wallet sign --ledger --mnemonic-derivation-path "PATH" --data --from-file message.json` with the same path. On a Ledger, cast 1.5.1 failed this step in practice with APDU error 6700 (Wrong length). If you see that, have a Trezor owner sign instead. For a Trezor, cast cannot sign this message. Use Trezor's own tool instead, writing each ' in the path as h: `trezorctl ethereum get-address -n "m/44h/60h/0h/0/N"` to check the address, then `trezorctl ethereum sign-typed-data -n "m/44h/60h/0h/0/N" message.json` to sign. See the [owner instructions](../README.md#check-your-owner-address-and-sign) for how to find the path, and for browser wallets. Compare the message or hash with what Open Watch printed before signing. Send back only the signature it prints.
3. Once enough owners have signed, run `python3 -m openwatch.sign receipt.json --safe SAFE --combine OWNER1:SIG1 OWNER2:SIG2 --rpc URL`. Use one address and signature pair per signing owner. Give a trusted RPC URL for the file's network or omit `--rpc` for Flare. Repeat `--rpc URL` to check more than one. Open Watch sorts the signatures and saves `receipt.signed.json` only if every read-only check rejects a damaged signature and accepts the combined one.

If the Safe already approved the message on chain with `signMessage`, attach the empty value `0x` with `python3 -m openwatch.sign receipt.json --signer SAFE --signature 0x --scheme eip1271` for the public record to check.

The public record checks the signature again. A receipt counts as signed by the controller only when the signer matches the controller. Your key stays in your wallet.
