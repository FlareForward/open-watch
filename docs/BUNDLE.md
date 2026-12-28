# Sign once for several contracts

A bundle lets your team sign one message for up to 20 contracts on the same chain. The public record checks each receipt against the chain and decides on each badge separately. If one contract has changed, the others can still earn badges.

First, [make and sign your team's list of live contracts](CONTRACT_LIST.md) and [post the signed list](../README.md#send-it-to-a-public-record). Keep the exact signed file the record accepted. The bundle includes its fingerprint.

## 1. Make the bundle

Replace `CHAIN` with the network name and `SIGNER` with the address that controls the contracts. For a wallet with several owners, use the wallet's address.

```sh
python3 -m openwatch.bundle make --chain CHAIN --signer SIGNER --list list.signed.json --out bundle.json
```

By default this reads every live address on the list. To select a group, add `--address ADDRESS ANOTHER_ADDRESS` or `--from deployments.json`. A deployment file uses the same [address and file rules](CONTRACT_LIST.md) as the list. Use `--key NAME` if the addresses are under a different name. Add `--rpc URL` to choose a trusted chain reader.

Check each printed address, its source, color and answer. The command sorts the addresses and includes each only once.

- The signer must be the controller of the contracts in the bundle. If different wallets control different contracts, make a bundle for each wallet.
- Only contracts with no upgrade path can join a bundle without a controller. The public record checks them against your signed list. If the check cannot identify who controls an upgrade, leave that contract out until you know why.
- Every address must be live. A retired or missing address, missing code, a failed read or a GRAY answer stops the whole bundle before signing. Fix the problem or select a smaller group.
- The record takes one bundle per project per hour, apart from your list updates. Posting the same bundle again never badges a contract it missed; make and sign a new bundle for that contract. Larger groups can time out, so include at most 20 contracts. If the unsigned bundle exceeds 30,000 bytes in compact form, split it into two smaller bundles.

## 2. Sign once

Review all the receipts in `bundle.json`. They stay unsigned inside the bundle. The signature covers the entire bundle, including the list fingerprint.

**For a wallet with several owners**, each signing owner prepares the same message on their own machine. Use the same `SIGNER` address as in step 1.

```sh
python3 -m openwatch.sign bundle.json --safe SIGNER --typed-data message.json
```

Each owner [checks their address and signs](../README.md#check-your-owner-address-and-sign) once. Combine the approvals with one address and signature pair per signing owner. Use a trusted RPC for this chain.

```sh
python3 -m openwatch.sign bundle.json --safe SIGNER --combine OWNER1:SIG1 OWNER2:SIG2 --rpc URL
```

**For a single signer**, run `python3 -m openwatch.sign bundle.json`. Sign the exact first line it prints in your wallet, then attach the signature.

```sh
python3 -m openwatch.sign bundle.json --signer SIGNER --signature SIGNATURE
```

## 3. Post the signed bundle

Replace `RECORD_URL` with the base URL of the public record. You must give a private folder for watcher tokens with `--token-out`. The command creates the folder if needed and checks that it can write there before sending the bundle.

```sh
python3 -m openwatch.post bundle bundle.signed.json --to RECORD_URL --token-out ../watch-tokens
```

The record requires a signature. Read each badge decision, reason and entry link, then check the final count. The command resends the same bundle after a short pause if the record answers HTTP 503. If it still returns 503 after the retries, it recorded nothing for any contract, and you can send the same signed bundle again later.

The record checks every contract before it replies, so the command waits up to five minutes. If the connection fails after the bundle was sent, the command names the failure and says the record may have recorded it. Open the entry pages before you send again: a repost returns no watcher tokens.

The command saves each new token in its own file named `<chain_id>_<address>.token`. If that file exists, the new token goes to a file ending in `.token.new`. If both exist, neither is overwritten. Keep these files private.

If any tokens could not be saved, the command reports how many. Check the folder, then make and sign a fresh bundle for those contracts. Posting the same bundle again does not reissue tokens.
