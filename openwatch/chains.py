"""Public network settings that do not require an API key."""


CHAINS = {
    "ethereum": {
        "chain_id": 1,
        "rpc": "https://ethereum-rpc.publicnode.com",
        "explorer_api": "https://eth.blockscout.com/api",
    },
    "flare": {
        "chain_id": 14,
        "rpc": "https://flare-api.flare.network/ext/C/rpc",
        "explorer_api": "https://flare-explorer.flare.network/api",
    },
    "songbird": {
        "chain_id": 19,
        "rpc": "https://songbird-api.flare.network/ext/C/rpc",
        "explorer_api": "https://songbird-explorer.flare.network/api",
    },
    "coston": {
        "chain_id": 16,
        "rpc": "https://coston-api.flare.network/ext/C/rpc",
        "explorer_api": "https://coston-explorer.flare.network/api",
    },
    "coston2": {
        "chain_id": 114,
        "rpc": "https://coston2-api.flare.network/ext/C/rpc",
        "explorer_api": "https://coston2-explorer.flare.network/api",
    },
    "base": {
        "chain_id": 8453,
        "rpc": "https://mainnet.base.org",
        "explorer_api": "https://base.blockscout.com/api",
    },
    "arbitrum": {
        "chain_id": 42161,
        "rpc": "https://arb1.arbitrum.io/rpc",
        "explorer_api": "https://arbitrum.blockscout.com/api",
    },
}
