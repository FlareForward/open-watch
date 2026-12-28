# Contributing

## Add a check

Create one folder under `checks/`. It must contain `check.py`, `selftest.py`, and either a `fixtures/` folder or a selftest that writes its own fixtures. Its `README.md` must have these five sections: What it catches, How to run, How to read the output, What it does not catch, and Source.

Use only the Python standard library. Print JSON by default. The document must have a `status` word and a `findings` list. Give every outcome its own status word, and add every status word to the runner table. A scan that finds no Solidity files is an error, never a clean result.

Add one selftest cell for every fixture. Add at least one mutation proof that changes a part that determines a result and confirms that the selftest fails.

## Test the change

Run:

```sh
make test
```

`make test` must pass both with and without the optional tools. `make live` is separate and optional: it reads four public mainnet contracts through the public RPC and explorer listed in the README, so it needs the network and sends those four addresses there. Every third-party reference must state its license and have a line in [CREDITS.md](CREDITS.md).

Pull requests are read for private data before merge. The maintainers never certify a result by hand and never take payment to change a result.
