# GitHub Action

The Open Watch Action runs the source checks in a repository and can also read deployed contract controls. It never touches a key, signs, or sends a transaction.

## Minimal workflow

Check out the repository before using the Action, then point `path` at the Solidity folder. The root README has a complete workflow that can be copied.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Folder of Solidity source to scan, relative to the repository. |
| `addresses` | empty | Optional newline-separated `chain:address` pairs. The key check does not run when this is empty. |
| `rpc` | empty | Optional RPC URL used for every address instead of the listed public RPCs. |
| `enforce` | `false` | Set to `true` to fail the job on a review source verdict or a RED or GRAY key answer. |
| `fail-on-error` | `false` | Set to `true` to make `enforce: true` also fail on an error source verdict. |
| `install-slither` | `true` | Set to `true` to install the optional source tools. Set to `false` to run without them. |
| `python-version` | `3.12` | Python version used to run the checks. |

Each address line uses a listed chain name followed by a contract address. A custom `rpc` changes where every listed address is read, but each line still supplies its chain name.

## Outputs

| Output | Meaning |
|---|---|
| `source-verdicts` | Counts in the form `clean=N review=N error=N`. |
| `key-answers` | Comma-separated answers in the form `chain:address:COLOR`. It is empty when no address was requested. |
| `results-path` | Relative path to `openwatch-source-checks.json`. |

The Action runs the source sweep with `--out openwatch-checks`. It uploads the short source result, every complete `openwatch-checks/*.json` check document, and all key-check receipts as the `openwatch-results` artifact. The artifact is retained for 30 days.

## Job summary

The job summary puts the source sweep's opening paragraph directly below the title. It uses the paragraph from the sweep result without rebuilding it. That paragraph is not a clearance. It states how many checks found nothing, found something to read, or could not run.

Requested key checks follow the paragraph. Each line gives the answer color, chain, address, and fixed answer sentence. The source table then gives the verdict, raw status word, check name, finding count, and the reasons for error verdicts. Review rows come first, error rows come next, and clean rows come last.

The sentence below the table says that an error verdict is never an all-clear. When Slither is unavailable, another sentence gives the number of checks that could not run and explains that `install-slither` can be enabled or Slither can be installed separately.

## Enforcement

With the default `enforce: false`, results are reported without failing the job. With `enforce: true`, any review source verdict and any RED or GRAY key answer fails the job. Error source verdicts are listed in the summary with their reasons and do not fail the job unless `fail-on-error: true` is also set. Clean source verdicts and GREEN or YELLOW key answers do not fail enforcement.

GRAY is reported once. The Action does not retry a key check in a loop.

## Optional tools

When `install-slither` is `true`, the Action creates a Python virtual environment in the runner's temporary folder and installs `slither-analyzer==0.11.6` and `solc-select==1.2.0` with `pip`. It installs a Solidity compiler through `solc-select` in the same temporary area. `OPENWATCH_SLITHER_PYTHON` points at the virtual environment's Python, and `OPENWATCH_SOLC` points at the compiler artifacts folder.

For the local equivalent of `install-slither`, run `python3 tools/install_tools.py` from the repository root.

When installation is disabled or fails, the Action still runs. Checks that need Slither or a compiler return an unavailable status with an error verdict, never a clean verdict. The summary states when Slither was unavailable. The other source checks, key checks, summary, outputs, and artifacts still run.

The Action reads repository files. When `addresses` is set it sends each address to the chosen RPC and to that network's public block explorer for the verified-source line. When optional tool installation is enabled it fetches the two tools from the Python Package Index and the pinned compiler from the Solidity project's release server. Nothing is sent anywhere else and nothing is sent to the people who publish this tool.
