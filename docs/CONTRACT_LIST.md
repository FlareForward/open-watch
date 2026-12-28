# List your live contracts

A badge counts only for a live address on your team's signed list. Make a separate list for each network. Put contracts your team no longer uses under `retired`.

Choose a project name with 1 to 80 printable characters. Replace the address placeholders below with full addresses, including `0x`. Omit `--retired` if you have no old contracts.

```sh
python3 -m openwatch.contract_list make --chain ethereum --project "Our project" --address LIVE_ADDRESS ANOTHER_LIVE_ADDRESS --retired OLD_ADDRESS --out list.json
```

You can also start from a deployment file. Open Watch takes only the addresses stored under a key named `address`, so owners, signers and other addresses in the same file are left out. If your file uses another name, add `--key <name>`; `--key "*"` takes every address in the file, which can include wallets or contracts belonging to other teams. The zero address is never taken.

```sh
python3 -m openwatch.contract_list make --chain ethereum --project "Our project" --from deployments.json --out list.json
```

Open Watch refuses files whose name or folder path contains `.env`, or the word `example`, `test`, `mock`, `fixture` or `sample` (singular or plural, in any mix of upper and lower case). This keeps example and test addresses out of the list.

Read the printed lines before you sign. Each address appears once with its first source. For instance, `deployments.json:$.contracts[0].proxy` means the proxy in the first entry under contracts. Addresses you enter yourself say `command line`.

Open `list.json` and check the project, chain name and number, creation time and both address lists. The network number must match the chain name. A file marked `custom` can use any positive network number. Addresses are lowercase and sorted. An address cannot be both live and retired.

Run `python3 -m openwatch.sign list.json`. The first line starts with `Open Watch contract list v1` and includes a fingerprint of the entire list except the signature. Your key stays in the wallet.

For one wallet, use "sign message" and paste the result into `python3 -m openwatch.sign list.json --signer ADDRESS --signature SIGNATURE`.

For a Safe, use the Safe address in place of `SAFE`. No hosted Safe service is needed. You can [practice with your Safe](../README.md#practice-with-your-safe) first. A practice signature is never posted and never earns a badge.

1. Each signing owner reviews `list.json` and runs `python3 -m openwatch.sign list.json --safe SAFE --typed-data message.json` to write the typed data and print the Safe message hash.
2. Find the path of your owner account, then run `cast wallet address --ledger --mnemonic-derivation-path "PATH"` on your own machine. It must print your owner address. If it does not, stop. Then run `cast wallet sign --ledger --mnemonic-derivation-path "PATH" --data --from-file message.json` with the same path. On a Ledger, cast 1.5.1 failed this step in practice with APDU error 6700 (Wrong length). If you see that, have a Trezor owner sign instead. For a Trezor, cast cannot sign this message. Use Trezor's own tool instead, writing each ' in the path as h: `trezorctl ethereum get-address -n "m/44h/60h/0h/0/N"` to check the address, then `trezorctl ethereum sign-typed-data -n "m/44h/60h/0h/0/N" message.json` to sign. See the [owner instructions](../README.md#check-your-owner-address-and-sign) for how to find the path, and for browser wallets. Compare the message or hash with what Open Watch printed before signing. Send back only the signature it prints.
3. Once enough owners have signed, run `python3 -m openwatch.sign list.json --safe SAFE --combine OWNER1:SIG1 OWNER2:SIG2 --rpc URL`. Use one address and signature pair per signing owner. Give a trusted RPC URL for the file's network or omit `--rpc` for Flare. Repeat `--rpc URL` to check more than one. Open Watch sorts the signatures and saves `list.signed.json` only if every read-only check rejects a damaged signature and accepts the combined one.

If the Safe already approved the message on chain with `signMessage`, attach the empty value `0x` with `python3 -m openwatch.sign list.json --signer SAFE --signature 0x --scheme eip1271` for the public record to check.

The public record checks the signature. When you replace a contract, move its old address to the retired list and sign a new list.

[Post the signed list](../README.md#send-it-to-a-public-record) before posting any receipts for its live addresses.
