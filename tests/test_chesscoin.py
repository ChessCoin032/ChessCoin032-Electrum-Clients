"""ChessCoin-specific tests: chain params, scrypt headers, PoS tx nTime,
segwit/Lightning disabled, static fee, and opening a 1.0.2 wallet file."""
import os
import shutil

import electrum_ecc as ecc

from electrum import bitcoin, blockchain, constants, descriptor, mnemonic
from electrum.bip21 import BITCOIN_BIP21_URI_SCHEME
from electrum.fee_policy import FeePolicy, FeeMethod
from electrum.simple_config import SimpleConfig
from electrum.storage import WalletStorage
from electrum.transaction import (PartialTransaction, PartialTxInput, PartialTxOutput,
                                  Transaction, TxOutpoint)
from electrum.wallet import Wallet
from electrum.wallet_db import WalletDB
from electrum.wizard import NewWalletWizard

from . import ElectrumTestCase

CHESSCOIN_DIR = os.path.join(os.path.dirname(__file__), "chesscoin")

# mainnet block 2512000 (PoS), fields from explorer.chesscoin032.com
BLOCK_2512000_HEADER = bytes.fromhex(
    "060000004dd69b8bfd661792c2984b9df30b867e955e55c0eaf67764c965da1e57b6c298"
    "acf816ac0a671af5f5aacadcb0769421b58e4a715cedf2e249ad7f14473195505d18ba6a"
    "89da0c1c00000000")
BLOCK_2512000_HASH = "5d0379c000e1b779eeb99865aa421daded699b1229bac672e48263c57e6ae9ad"
BLOCK_2511999_HASH = "98c2b6571eda65c96477f6eac0555e957e860bf39d4b98c2921766fd8b9bd64d"

# Signed by ChessCoin Electrum 1.0.2 (secret 0x11*32, prevout ab*32:1, nseq 0xfffffffd, version 1)
SECRET = bytes.fromhex("11" * 32)
TX_VECTORS = [
    dict(amt_in=5_0000_0000, amt_out=4_9995_6520, time=1790900000, locktime=2512790,
         txid="f96da4ab3bf63417da4f52908191317aaaeccb02479cb7b29e32484c31bdfebc",
         raw="0100000020f7be6a01abababababababababababababababababababababababababababababababab010000006a47304402202bfe2343a99a1dbc0eddf423ebc05295afcce93ad1e08a76059cf6b8d979d92202205b7af810b2778cd7c09a75d4b80077e442b1bf88fba817348f4bdea64adb85ea0121034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aafdffffff0128bbcc1d000000001976a914222222222222222222222222222222222222222288ac96572600"),
    dict(amt_in=12_345_678, amt_out=10_000_000, time=1700000000, locktime=0,
         txid="2e4e86c49fcf5b8f2d18263858e673d4d183818b8579a32a68e15e3fa908a790",
         raw="0100000000f1536501abababababababababababababababababababababababababababababababab010000006a4730440220379b9b78beed4fd0afe849dd839e8db0757d649ee3f7fb1f01396b8d6e8bfcbc0220737748279ba70cf6a083b98f2d1a9a3fee259aa2ee6649cb25567bea32cfa1c50121034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aafdffffff0180969800000000001976a914222222222222222222222222222222222222222288ac00000000"),
]


class TestChesscoinChain(ElectrumTestCase):
    CHESSCOIN = True

    def test_net_selected(self):
        self.assertIs(constants.net, constants.ChesscoinMainnet)
        self.assertEqual("mainnet", constants.net.NET_NAME)
        self.assertEqual(SimpleConfig({'electrum_path': self.electrum_path}).get_selected_chain(),
                         constants.ChesscoinMainnet)

    def test_header_hash_is_scrypt(self):
        self.assertEqual(BLOCK_2512000_HASH, blockchain.hash_raw_header(BLOCK_2512000_HEADER))
        hdr = blockchain.deserialize_header(BLOCK_2512000_HEADER, 2512000)
        self.assertEqual(BLOCK_2512000_HASH, blockchain.hash_header(hdr))
        self.assertEqual(BLOCK_2511999_HASH, hdr['prev_block_hash'])

    def test_verify_header_pos(self):
        hdr = blockchain.deserialize_header(BLOCK_2512000_HEADER, 2512000)
        # PoS: bits/PoW not checked, only the hash chain
        blockchain.Blockchain.verify_header(hdr, BLOCK_2511999_HASH, target=0,
                                            expected_header_hash=BLOCK_2512000_HASH)
        with self.assertRaises(blockchain.InvalidHeader):
            blockchain.Blockchain.verify_header(hdr, "00" * 32, target=0)
        with self.assertRaises(blockchain.InvalidHeader):
            blockchain.Blockchain.verify_header(hdr, BLOCK_2511999_HASH, target=0,
                                                expected_header_hash="11" * 32)

    def test_checkpoints_loaded(self):
        cps = constants.net.CHECKPOINTS
        self.assertGreater(len(cps), 1000)
        self.assertEqual("0000000dd47229c90a9b7d6b1700abdb18766d50318992d9f8573275360637ed", cps[0][0])

    def test_addresses_and_wif(self):
        pub = ecc.ECPrivkey(SECRET).get_public_key_bytes(compressed=True)
        self.assertEqual("CfUho8GT9HCtjZWv76vokpk5efJoqy3Yoa", bitcoin.pubkey_to_address('p2pkh', pub.hex()))
        wif = bitcoin.serialize_privkey(SECRET, True, 'p2pkh')
        self.assertEqual("p2pkh:Q62YN7yG4C7j1dLMJxbqiJAYe9MYHWX41M61Tm57JDMUsqAtWDri", wif)
        self.assertEqual(('p2pkh', SECRET, True), bitcoin.deserialize_privkey(wif))
        self.assertTrue(bitcoin.is_address("CKaNSBvJi5NT5KzNVLWEWXbGSXT1G8BaSg"))
        # bitcoin address is not valid here
        self.assertFalse(bitcoin.is_address("1KRW8pH6HFHZh889VDq6fEKvmrsmApwNfe"))

    def test_segwit_disabled(self):
        prog = bytes(20)
        from electrum import segwit_addr
        c1 = segwit_addr.encode_segwit_address("c", 0, prog)
        self.assertFalse(bitcoin.is_address(c1))  # never treat witness programs as valid
        with self.assertRaises(bitcoin.BitcoinException):
            bitcoin.deserialize_privkey("p2wpkh:Q62YN7yG4C7j1dLMJxbqiJAYe9MYHWX41M61Tm57JDMUsqAtWDri")
        with self.assertRaises(bitcoin.BitcoinException):
            bitcoin.deserialize_privkey("p2wpkh-p2sh:Q62YN7yG4C7j1dLMJxbqiJAYe9MYHWX41M61Tm57JDMUsqAtWDri")
        # bitcoin net (tests only) still knows segwit
        self.assertTrue(bitcoin.is_address(segwit_addr.encode_segwit_address("bc", 0, prog),
                                           net=constants.BitcoinMainnet))

    def test_wizard_rejects_segwit_seed(self):
        seed = mnemonic.Mnemonic('en').make_seed(seed_type='segwit')
        wiz = NewWalletWizard.__new__(NewWalletWizard)  # validate_seed has no state deps beyond logger
        from electrum.logging import get_logger
        wiz._logger = get_logger(__name__)
        valid, seed_type, msg, _ = wiz.validate_seed(seed, 'electrum', 'standard')
        self.assertEqual('segwit', seed_type)
        self.assertFalse(valid)
        seed = mnemonic.Mnemonic('en').make_seed(seed_type='standard')
        valid, seed_type, msg, _ = wiz.validate_seed(seed, 'electrum', 'standard')
        self.assertTrue(valid)

    def test_static_fee(self):
        for d in ('eta:2', 'mempool:1000000', 'feerate:1000'):
            p = FeePolicy(d)
            self.assertEqual(FeeMethod.FEERATE, p.method)
            self.assertEqual(43480, p.fee_per_kb(None))
            p.set_value_from_slider_pos(0)
            self.assertEqual(43480, p.fee_per_kb(None))
        self.assertEqual(9827, FeePolicy('eta:2').estimate_fee(226))
        self.assertEqual(1234, FeePolicy('fixed:1234').estimate_fee(226))

    def test_bip21_scheme(self):
        self.assertEqual('chesscoin', BITCOIN_BIP21_URI_SCHEME)


class TestChesscoinTransactions(ElectrumTestCase):
    CHESSCOIN = True

    def test_deserialize_roundtrip(self):
        for v in TX_VECTORS:
            tx = Transaction(v['raw'])
            self.assertEqual(v['txid'], tx.txid())
            self.assertEqual(v['time'], tx.time)
            self.assertEqual(1, tx.version)
            self.assertEqual(v['locktime'], tx.locktime)
            self.assertEqual(v['raw'], tx.serialize_to_network())
            self.assertEqual(v['time'], tx.to_json()['time'])

    def test_sign_matches_legacy_1_0_2(self):
        pub = ecc.ECPrivkey(SECRET).get_public_key_bytes(compressed=True)
        dest = bitcoin.hash160_to_p2pkh(bytes.fromhex('22' * 20))
        for v in TX_VECTORS:
            txin = PartialTxInput(prevout=TxOutpoint.from_str('ab' * 32 + ':1'))
            txin._trusted_value_sats = v['amt_in']
            txin.nsequence = 0xfffffffd
            txin.script_descriptor = descriptor.get_singlesig_descriptor_from_legacy_leaf(
                pubkey=pub.hex(), script_type='p2pkh')
            tx = PartialTransaction.from_io(
                [txin], [PartialTxOutput.from_address_and_value(dest, v['amt_out'])],
                locktime=v['locktime'], version=1, BIP69_sort=False)
            tx.time = v['time']
            # PSBT round-trip keeps nTime
            tx2 = PartialTransaction.from_raw_psbt(tx.serialize_as_bytes(force_psbt=True))
            self.assertEqual(v['time'], tx2.time)
            tx.sign({pub: SECRET})
            self.assertTrue(tx.is_complete())
            self.assertEqual(v['raw'], tx.serialize_to_network())
            self.assertEqual(v['txid'], tx.txid())

    def test_new_tx_defaults(self):
        tx = PartialTransaction()
        self.assertEqual(1, tx.version)
        self.assertGreater(tx.time, 1_700_000_000)


class TestChesscoinLegacyWallet(ElectrumTestCase):
    CHESSCOIN = True

    async def test_open_1_0_2_wallet(self):
        # wallet file written by ChessCoin Electrum 1.0.2 (seed_version 43)
        path = os.path.join(self.electrum_path, "chesscoin_1_0_2_standard")
        os.makedirs(self.electrum_path, exist_ok=True)
        shutil.copy(os.path.join(CHESSCOIN_DIR, "chesscoin_1_0_2_standard"), path)
        config = SimpleConfig({'electrum_path': self.electrum_path})
        storage = WalletStorage(path)
        db = WalletDB(storage.read(), storage=storage, upgrade=True)
        w = Wallet(db, config=config)
        self.assertEqual('p2pkh', w.txin_type)
        self.assertFalse(w.can_have_lightning())
        self.assertEqual(["CWtidaV6ETz3xoSHkQay7KLAz6ExwTRCcw", "CZKQyLnjVWd1Mw9z66nxxMUyTqeGapadRQ",
                          "CaxdEYxRpr49e4mJdDbkQS5exuisDGtu6h"], w.get_receiving_addresses()[:3])
        self.assertEqual(["CdsGGH4vjCYn8Sjufe1NvxHam9ACyMn62W", "CVhEyQKbotdWWbUyqdpnYG5banEbGdMxKV"],
                         w.get_change_addresses()[:2])
        self.assertEqual(constants.ChesscoinMainnet.GENESIS, w.db.get('genesis_blockhash'))


class TestChesscoinNetwork(ElectrumTestCase):
    CHESSCOIN = True

    def test_no_fee_rpcs(self):
        # chesscoind 0.32 has no estimatefee/getnetworkinfo: requesting them makes
        # ElectrumX return a daemon error, which used to drop the connection.
        self.assertFalse(constants.net.SERVER_HAS_FEE_ESTIMATES)

    def test_server_display_names(self):
        from electrum.interface import ServerAddr
        self.assertEqual("ChessCoin032-Wilhelm-Steinitz:57302",
                         constants.server_display_name("54.36.163.33:57302"))
        self.assertEqual("ChessCoin032-Emanuel-Lasker:57302:s",
                         constants.server_display_name("51.178.41.236:57302:s"))
        self.assertEqual("1.2.3.4:57302", constants.server_display_name("1.2.3.4:57302"))
        # names typed/shown in the GUI parse back to the real host
        s = ServerAddr.from_str_with_inference("ChessCoin032-Vera-Menchik:57302:s")
        self.assertEqual("54.38.157.243", s.host)
        self.assertEqual(57302, s.port)
        self.assertEqual("s", s.protocol)

    def test_default_servers(self):
        servers = constants.net.DEFAULT_SERVERS
        self.assertEqual({"54.36.163.33", "51.178.41.236", "54.38.157.243"}, set(servers))
        for v in servers.values():
            self.assertEqual("57302", v["s"])

    def test_no_upstream_terms_or_fx(self):
        self.assertFalse(constants.net.SHOW_UPSTREAM_TERMS_OF_USE)
        self.assertFalse(constants.net.FX_ENABLED)

    def test_header_batch_and_website(self):
        self.assertEqual(2, constants.net.HEADER_CHUNKS_PER_BATCH)
        from electrum.gui.qt.main_window import OFFICIAL_WEBSITE
        self.assertEqual("https://chesscoin032.github.io/", OFFICIAL_WEBSITE)

    def test_checkpoint_tool_target(self):
        import importlib.util
        path = os.path.join(os.path.dirname(__file__), "..", "contrib", "chesscoin", "update_checkpoints.py")
        spec = importlib.util.spec_from_file_location("update_checkpoints", path)
        m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
        for bits in (0x1c0cda89, 0x1d00ffff, 0x1e0fffff):
            self.assertEqual(blockchain.Blockchain.bits_to_target(bits), m.bits_to_target(bits))
        self.assertEqual(BLOCK_2512000_HASH, m.scrypt_hash(BLOCK_2512000_HEADER))

    def test_header_sync_uses_all_servers(self):
        self.assertTrue(constants.ChesscoinMainnet.HEADER_SYNC_USE_ALL_SERVERS)
        self.assertFalse(constants.BitcoinMainnet.HEADER_SYNC_USE_ALL_SERVERS)  # upstream behaviour unchanged

    def test_platform_versions(self):
        from electrum import version
        self.assertEqual("1.0.3", version.ELECTRUM_APP_VERSION)
        self.assertEqual("1.0.3.1", version.ELECTRUM_VERSION_WINDOWS)
        self.assertEqual("1.0.3.2", version.ELECTRUM_VERSION_LINUX)
        self.assertEqual("1.0.3.3", version.ELECTRUM_VERSION_MACOS)
        self.assertEqual("1.0.3.4", version.ELECTRUM_VERSION_ANDROID)
        self.assertIn(version.ELECTRUM_VERSION, (version.ELECTRUM_VERSION_WINDOWS, version.ELECTRUM_VERSION_LINUX,
                                                 version.ELECTRUM_VERSION_MACOS, version.ELECTRUM_VERSION_ANDROID))

    def test_bip39_default_derivation_like_1_0_2(self):
        from electrum.keystore import bip44_derivation, from_bip43_rootseed, bip39_to_seed
        self.assertEqual("m/44h/4146h/0h", bip44_derivation(0, bip43_purpose=44))
        # "Detect Existing Accounts": legacy p2pkh only, and the 1.0.2 source coin type 248 is scanned too
        fmts = constants.net.BIP39_WALLET_FORMATS
        self.assertEqual({"p2pkh"}, {f["script_type"] for f in fmts})
        self.assertIn("m/44'/4146'/0'", [f["derivation_path"] for f in fmts])
        self.assertIn("m/44'/248'/0'", [f["derivation_path"] for f in fmts])
        ks = from_bip43_rootseed(bip39_to_seed("abandon " * 11 + "about", passphrase=""),
                                 derivation="m/44'/4146'/0'", xtype="standard")
        self.assertEqual("m/44h/4146h/0h", ks.get_derivation_prefix())
        addr = ks.derive_pubkey(False, 0).hex()
        from electrum import bitcoin
        self.assertTrue(bitcoin.pubkey_to_address("p2pkh", addr).startswith("C"))

    def test_import_any_detection(self):
        from electrum.wizard import detect_import_text
        from electrum import mnemonic, keystore
        from electrum.bip32 import BIP32Node
        el = mnemonic.Mnemonic('en').make_seed(seed_type='standard')
        self.assertEqual('electrum_seed', detect_import_text("  " + el.upper() + "\n")[0])
        kind, data, _m = detect_import_text("abandon " * 11 + "about")
        self.assertEqual('bip39_seed', kind)
        self.assertEqual(('bip39', 'haveseed', 'standard'), (data['seed_variant'], data['keystore_type'], data['wallet_type']))
        self.assertIsNone(detect_import_text(mnemonic.Mnemonic('en').make_seed(seed_type='segwit'))[0])
        self.assertIsNone(detect_import_text("abandon " * 12)[0])  # bad checksum
        node = BIP32Node.from_rootseed(b"\x01" * 32, xtype='standard')
        self.assertEqual('master_key', detect_import_text(node.to_xprv())[0])
        self.assertEqual('master_key', detect_import_text(node.to_xpub())[0])
        self.assertIsNone(detect_import_text(BIP32Node.from_rootseed(b"\x01" * 32, xtype='p2wpkh').to_xpub())[0])
        wif = bitcoin.serialize_privkey(b"\x02" * 32, True, 'p2pkh')
        kind, data, _m = detect_import_text(wif + "\n" + bitcoin.serialize_privkey(b"\x03" * 32, True, 'p2pkh'))
        self.assertEqual(('private_keys', 'imported'), (kind, data['wallet_type']))
        addr = bitcoin.pubkey_to_address('p2pkh', keystore.ecc.ECPrivkey(b"\x02" * 32).get_public_key_hex())
        self.assertEqual('addresses', detect_import_text(addr)[0])
        self.assertIsNone(detect_import_text("hello world")[0])
        self.assertIsNone(detect_import_text("")[0])

    def test_dummy_swap_address_does_not_break_send_dialog(self):
        # the Send dialog asks the tx for a (segwit) swap dummy output; that must not raise on ChessCoin
        from electrum.bitcoin import DummyAddress
        tx = PartialTransaction.from_io([], [PartialTxOutput.from_address_and_value(
            bitcoin.pubkey_to_address('p2pkh', ecc.ECPrivkey(b"\x07" * 32).get_public_key_hex()), 1000)])
        self.assertIsNone(tx.get_dummy_output(DummyAddress.SWAP))
        self.assertIsNone(tx.get_dummy_output(DummyAddress.CHANNEL))
