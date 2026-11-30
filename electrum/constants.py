# -*- coding: utf-8 -*-
#
# Electrum - lightweight Bitcoin client
# Copyright (C) 2018 The Electrum developers
#
# Permission is hereby granted, free of charge, to any person
# obtaining a copy of this software and associated documentation files
# (the "Software"), to deal in the Software without restriction,
# including without limitation the rights to use, copy, modify, merge,
# publish, distribute, sublicense, and/or sell copies of the Software,
# and to permit persons to whom the Software is furnished to do so,
# subject to the following conditions:
#
# The above copyright notice and this permission notice shall be
# included in all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
# EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
# MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
# NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
# BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
# ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
# CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

import copy
import os
import json
from typing import Sequence, Tuple, Mapping, Type, List, Optional

from .lntransport import LNPeerAddr
from .util import inv_dict, all_subclasses, classproperty
from . import bitcoin


def read_json(filename, default=None):
    path = os.path.join(os.path.dirname(__file__), filename)
    try:
        with open(path, 'r') as f:
            r = json.loads(f.read())
    except Exception:
        if default is None:
            # Sometimes it's better to hard-fail: the file might be missing
            # due to a packaging issue, which might otherwise go unnoticed.
            raise
        r = default
    return r


def create_fallback_node_list(fallback_nodes_dict: dict[str, dict]) -> List[LNPeerAddr]:
    """Take a json dict of fallback nodes like: k:node_id, v:{k:'host', k:'port'} and return LNPeerAddr list"""
    fallback_nodes = []
    for node_id, address in fallback_nodes_dict.items():
        fallback_nodes.append(
            LNPeerAddr(host=address['host'], port=int(address['port']), pubkey=bytes.fromhex(node_id)))
    return fallback_nodes


GIT_REPO_URL = "https://github.com/ChessCoin032/ChessCoin032-Electrum-Clients"
GIT_REPO_ISSUES_URL = "https://github.com/ChessCoin032/ChessCoin032-Electrum-Clients/issues"
RELEASE_NOTES_URL = "https://raw.githubusercontent.com/ChessCoin032/ChessCoin032-Electrum-Clients/refs/heads/main/RELEASE-NOTES"
BIP39_WALLET_FORMATS = read_json('bip39_wallet_formats.json')


class AbstractNet:

    NET_NAME: str
    BIP39_WALLET_FORMATS = BIP39_WALLET_FORMATS  # used by "Detect Existing Accounts"
    TESTNET: bool
    WIF_PREFIX: int
    ADDRTYPE_P2PKH: int
    ADDRTYPE_P2SH: int
    SEGWIT_HRP: str
    BOLT11_HRP: str
    GENESIS: str
    BLOCK_HEIGHT_FIRST_LIGHTNING_CHANNELS: int = 0
    BIP44_COIN_TYPE: int
    LN_REALM_BYTE: int
    DEFAULT_PORTS: Mapping[str, str]
    LN_DNS_SEEDS: Sequence[str]
    XPRV_HEADERS: Mapping[str, int]
    XPRV_HEADERS_INV: Mapping[int, str]
    XPUB_HEADERS: Mapping[str, int]
    XPUB_HEADERS_INV: Mapping[int, str]

    # --- chain-specific consensus/feature flags (ChessCoin fork) ---
    # PoS (Peercoin/Novacoin lineage) transactions carry a 4-byte nTime after nVersion.
    TX_HAS_NTIME: bool = False
    # Default tx version for newly created transactions.
    TX_DEFAULT_VERSION: int = 2
    # Block header hash function: 'sha256d' or 'scrypt' (N=1024, r=1, p=1).
    HEADER_HASH: str = 'sha256d'
    # Verify bits/PoW of headers. Must be False for PoS chains, where the
    # Bitcoin retarget rules do not apply; checkpoints are then the only anchor.
    CHECK_POW: bool = True
    SUPPORTS_SEGWIT: bool = True
    SUPPORTS_LIGHTNING: bool = True
    # If set, fee rate is fixed at this value (sat/kvB) and dynamic fees are disabled.
    STATIC_FEERATE_PER_KB: Optional[int] = None
    # Fiat exchange-rate providers quote BTC; disable on other coins.
    FX_ENABLED: bool = True
    # Whether servers can answer blockchain.estimatefee / blockchain.relayfee /
    # mempool.get_fee_histogram. ElectrumX in front of chesscoind 0.32 returns a daemon
    # error for these (no estimatefee/getnetworkinfo RPC), which would drop the connection.
    SERVER_HAS_FEE_ESTIMATES: bool = True
    # Upstream Electrum's terms of use (Electrum Technologies GmbH) only apply to Electrum itself.
    SHOW_UPSTREAM_TERMS_OF_USE: bool = True
    # Header sync: number of 2016-header chunks requested concurrently.
    # ElectrumX throttles costly sessions; too many parallel chunk requests can make
    # replies exceed the request timeout, which drops the connection.
    HEADER_CHUNKS_PER_BATCH: int = 10
    # Header sync: also download full chunks from the other connected servers (each chunk is
    # still verified against the local chain/checkpoints; failures fall back to the main one).
    HEADER_SYNC_USE_ALL_SERVERS: bool = False
    # Display names for known servers (GUI only): {host: name}
    SERVER_DISPLAY_NAMES: Mapping[str, str] = {}
    # Hidden from CLI --help (still usable); used for networks kept only for tests.
    HIDDEN: bool = False

    @classmethod
    def max_checkpoint(cls) -> int:
        return max(0, len(cls.CHECKPOINTS) * 2016 - 1)

    @classmethod
    def rev_genesis_bytes(cls) -> bytes:
        return bytes.fromhex(cls.GENESIS)[::-1]

    @classmethod
    def set_as_network(cls) -> None:
        global net
        net = cls

    _cached_default_servers = None
    @classproperty
    def DEFAULT_SERVERS(cls) -> Mapping[str, Mapping[str, str]]:
        if cls._cached_default_servers is None:
            default_file = {} if cls.TESTNET else None  # for mainnet we hard-fail if the file is missing.
            d = read_json(os.path.join('chains', cls.NET_NAME, 'servers.json'), default_file)
            # sanity check
            for k, v in d.items():
                assert isinstance(v, dict), f'value for {k} not a dict in servers.json'
                assert all(isinstance(v2, str) for v2 in v.values()), f'non-str values for key {k} in servers.json'
            cls._cached_default_servers = d
        return copy.deepcopy(cls._cached_default_servers)

    _cached_fallback_lnnodes = None
    @classproperty
    def FALLBACK_LN_NODES(cls) -> Sequence[LNPeerAddr]:
        if cls._cached_fallback_lnnodes is None:
            default_file = {} if cls.TESTNET else None  # for mainnet we hard-fail if the file is missing.
            d = read_json(os.path.join('chains', cls.NET_NAME, 'fallback_lnnodes.json'), default_file)
            cls._cached_fallback_lnnodes = create_fallback_node_list(d)
        return cls._cached_fallback_lnnodes

    _cached_checkpoints = None
    @classproperty
    def CHECKPOINTS(cls) -> Sequence[Tuple[str, int]]:
        if cls._cached_checkpoints is None:
            default_file = [] if cls.TESTNET else None  # for mainnet we hard-fail if the file is missing.
            cls._cached_checkpoints = read_json(os.path.join('chains', cls.NET_NAME, 'checkpoints.json'), default_file)
        return cls._cached_checkpoints

    @classmethod
    def datadir_subdir(cls) -> Optional[str]:
        """The name of the folder in the filesystem.
        None means top-level, used by mainnet.
        """
        return cls.NET_NAME

    @classmethod
    def cli_flag(cls) -> str:
        """as used in e.g. `$ run_electrum --testnet4`"""
        return cls.NET_NAME

    @classmethod
    def config_key(cls) -> str:
        """as used for SimpleConfig.get()"""
        return cls.NET_NAME


class ChesscoinMainnet(AbstractNet):
    """ChessCoin 0.32 mainnet (PoS + scrypt, Novacoin/Peercoin lineage)."""

    NET_NAME = "mainnet"
    TESTNET = False
    WIF_PREFIX = 0x9C
    ADDRTYPE_P2PKH = 28
    ADDRTYPE_P2SH = 85
    SEGWIT_HRP = "c"           # unused: SUPPORTS_SEGWIT = False
    BOLT11_HRP = SEGWIT_HRP    # unused: SUPPORTS_LIGHTNING = False
    GENESIS = "0000048f94311e912681a9a25eb553e4a4d1703689c5f9a264c7b07245c7ff1f"
    DEFAULT_PORTS = {'t': '57301', 's': '57302'}

    # Same version bytes as Bitcoin (as in ChessCoin Electrum 1.0.x). Only 'standard'
    # is reachable since SUPPORTS_SEGWIT = False; the rest keep lookups working.
    XPRV_HEADERS = {
        'standard':    0x0488ade4,  # xprv
        'p2wpkh-p2sh': 0x049d7878,  # yprv
        'p2wsh-p2sh':  0x0295b005,  # Yprv
        'p2wpkh':      0x04b2430c,  # zprv
        'p2wsh':       0x02aa7a99,  # Zprv
    }
    XPRV_HEADERS_INV = inv_dict(XPRV_HEADERS)
    XPUB_HEADERS = {
        'standard':    0x0488b21e,  # xpub
        'p2wpkh-p2sh': 0x049d7cb2,  # ypub
        'p2wsh-p2sh':  0x0295b43f,  # Ypub
        'p2wpkh':      0x04b24746,  # zpub
        'p2wsh':       0x02aa7ed3,  # Zpub
    }
    XPUB_HEADERS_INV = inv_dict(XPUB_HEADERS)
    # BIP39/SLIP39 restore: default path shown by ChessCoin Electrum 1.0.2 (Windows) is m/44'/4146'/0'
    BIP44_COIN_TYPE = 4146
    LN_REALM_BYTE = 0
    LN_DNS_SEEDS = []
    # "Detect Existing Accounts" scans these (legacy p2pkh only: no segwit on ChessCoin).
    # m/44'/248'/0' is also scanned, since 248 was the coin type in the 1.0.2 source code.
    BIP39_WALLET_FORMATS = [
        {"description": "ChessCoin Electrum BIP44 legacy", "derivation_path": "m/44'/4146'/0'",
         "script_type": "p2pkh", "iterate_accounts": True},
        {"description": "BIP44 legacy (coin type 248)", "derivation_path": "m/44'/248'/0'",
         "script_type": "p2pkh", "iterate_accounts": True},
        {"description": "BIP44 legacy (coin type 0)", "derivation_path": "m/44'/0'/0'",
         "script_type": "p2pkh", "iterate_accounts": True},
        {"description": "Non-standard legacy", "derivation_path": "m/0'",
         "script_type": "p2pkh", "iterate_accounts": True},
    ]

    TX_HAS_NTIME = True
    TX_DEFAULT_VERSION = 1
    HEADER_HASH = 'scrypt'
    CHECK_POW = False
    SUPPORTS_SEGWIT = False
    SUPPORTS_LIGHTNING = False
    STATIC_FEERATE_PER_KB = 43480
    FX_ENABLED = False
    SERVER_HAS_FEE_ESTIMATES = False
    SHOW_UPSTREAM_TERMS_OF_USE = False
    HEADER_CHUNKS_PER_BATCH = 2
    HEADER_SYNC_USE_ALL_SERVERS = True
    SERVER_DISPLAY_NAMES = {  # same names as ChessCoin Electrum 1.0.x
        "54.36.163.33": "ChessCoin032-Wilhelm-Steinitz",
        "vps-f40cfe72.vps.ovh.net": "ChessCoin032-Wilhelm-Steinitz",
        "51.178.41.236": "ChessCoin032-Emanuel-Lasker",
        "vps-84983adc.vps.ovh.net": "ChessCoin032-Emanuel-Lasker",
        "54.38.157.243": "ChessCoin032-Vera-Menchik",
        "vps-2e25352c.vps.ovh.net": "ChessCoin032-Vera-Menchik",
    }

    _cached_fallback_lnnodes = []

    @classmethod
    def datadir_subdir(cls):
        return None


class BitcoinMainnet(AbstractNet):
    """Kept so the upstream Bitcoin unit-test vectors still run. Not for end users."""

    NET_NAME = "bitcoin"
    HIDDEN = True
    TESTNET = False
    WIF_PREFIX = 0x80
    ADDRTYPE_P2PKH = 0
    ADDRTYPE_P2SH = 5
    SEGWIT_HRP = "bc"
    BOLT11_HRP = SEGWIT_HRP
    GENESIS = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
    DEFAULT_PORTS = {'t': '50001', 's': '50002'}
    BLOCK_HEIGHT_FIRST_LIGHTNING_CHANNELS = 497000

    XPRV_HEADERS = {
        'standard':    0x0488ade4,  # xprv
        'p2wpkh-p2sh': 0x049d7878,  # yprv
        'p2wsh-p2sh':  0x0295b005,  # Yprv
        'p2wpkh':      0x04b2430c,  # zprv
        'p2wsh':       0x02aa7a99,  # Zprv
    }
    XPRV_HEADERS_INV = inv_dict(XPRV_HEADERS)
    XPUB_HEADERS = {
        'standard':    0x0488b21e,  # xpub
        'p2wpkh-p2sh': 0x049d7cb2,  # ypub
        'p2wsh-p2sh':  0x0295b43f,  # Ypub
        'p2wpkh':      0x04b24746,  # zpub
        'p2wsh':       0x02aa7ed3,  # Zpub
    }
    XPUB_HEADERS_INV = inv_dict(XPUB_HEADERS)
    BIP44_COIN_TYPE = 0
    LN_REALM_BYTE = 0
    LN_DNS_SEEDS = [
        'nodes.lightning.directory.',
        'lseed.bitcoinstats.com.',
        'lseed.darosior.ninja',
    ]


class BitcoinTestnet(AbstractNet):

    NET_NAME = "testnet"
    TESTNET = True
    WIF_PREFIX = 0xef
    ADDRTYPE_P2PKH = 111
    ADDRTYPE_P2SH = 196
    SEGWIT_HRP = "tb"
    BOLT11_HRP = SEGWIT_HRP
    GENESIS = "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943"
    DEFAULT_PORTS = {'t': '51001', 's': '51002'}

    XPRV_HEADERS = {
        'standard':    0x04358394,  # tprv
        'p2wpkh-p2sh': 0x044a4e28,  # uprv
        'p2wsh-p2sh':  0x024285b5,  # Uprv
        'p2wpkh':      0x045f18bc,  # vprv
        'p2wsh':       0x02575048,  # Vprv
    }
    XPRV_HEADERS_INV = inv_dict(XPRV_HEADERS)
    XPUB_HEADERS = {
        'standard':    0x043587cf,  # tpub
        'p2wpkh-p2sh': 0x044a5262,  # upub
        'p2wsh-p2sh':  0x024289ef,  # Upub
        'p2wpkh':      0x045f1cf6,  # vpub
        'p2wsh':       0x02575483,  # Vpub
    }
    XPUB_HEADERS_INV = inv_dict(XPUB_HEADERS)
    BIP44_COIN_TYPE = 1
    LN_REALM_BYTE = 1
    LN_DNS_SEEDS = [  # TODO investigate this again
        #'test.nodes.lightning.directory.',  # times out.
        #'lseed.bitcoinstats.com.',  # ignores REALM byte and returns mainnet peers...
    ]


class BitcoinTestnet4(BitcoinTestnet):

    NET_NAME = "testnet4"
    GENESIS = "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043"
    LN_DNS_SEEDS = []


class BitcoinRegtest(BitcoinTestnet):

    NET_NAME = "regtest"
    SEGWIT_HRP = "bcrt"
    BOLT11_HRP = SEGWIT_HRP
    GENESIS = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
    LN_DNS_SEEDS = []


class BitcoinSimnet(BitcoinTestnet):

    NET_NAME = "simnet"
    WIF_PREFIX = 0x64
    ADDRTYPE_P2PKH = 0x3f
    ADDRTYPE_P2SH = 0x7b
    SEGWIT_HRP = "sb"
    BOLT11_HRP = SEGWIT_HRP
    GENESIS = "683e86bd5c6d110d91b94b97137ba6bfe02dbbdb8e3dff722a669b5d69d77af6"
    LN_DNS_SEEDS = []


class BitcoinSignet(BitcoinTestnet):

    NET_NAME = "signet"
    BOLT11_HRP = "tbs"
    GENESIS = "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6"
    LN_DNS_SEEDS = []


class BitcoinMutinynet(BitcoinTestnet):

    NET_NAME = "mutinynet"
    BOLT11_HRP = "tbs"
    GENESIS = "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6"
    LN_DNS_SEEDS = []


NETS_LIST = tuple(all_subclasses(AbstractNet))  # type: Sequence[Type[AbstractNet]]
NETS_LIST = tuple(sorted(NETS_LIST, key=lambda x: x.NET_NAME))

assert len(NETS_LIST) == len(set([chain.NET_NAME for chain in NETS_LIST])), "NET_NAME must be unique for each concrete AbstractNet"
assert len(NETS_LIST) == len(set([chain.datadir_subdir() for chain in NETS_LIST])), "datadir must be unique for each concrete AbstractNet"
assert len(NETS_LIST) == len(set([chain.cli_flag() for chain in NETS_LIST])), "cli_flag must be unique for each concrete AbstractNet"
assert len(NETS_LIST) == len(set([chain.config_key() for chain in NETS_LIST])), "config_key must be unique for each concrete AbstractNet"

# don't import net directly, import the module instead (so that net is singleton)
net = ChesscoinMainnet  # type: Type[AbstractNet]


def server_display_name(s: str) -> str:
    """GUI only: show the known name for a server host, e.g.
    '54.36.163.33:57302' -> 'ChessCoin032-Wilhelm-Steinitz:57302'."""
    if not s:
        return s
    for host, name in net.SERVER_DISPLAY_NAMES.items():
        if s == host or s.startswith(host + ":"):
            return name + s[len(host):]
    return s


def server_from_display_name(s: str) -> str:
    """Inverse of server_display_name: map a display name back to its host (IP preferred)."""
    if not s:
        return s
    for host, name in net.SERVER_DISPLAY_NAMES.items():  # IPs are listed first
        if s == name or s.startswith(name + ":"):
            return host + s[len(name):]
    return s
