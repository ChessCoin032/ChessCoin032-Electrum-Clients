"""ChessCoin fork: skip upstream tests for features removed or changed in this fork."""
import pytest

# (substring of test id, reason)
_SKIPS = [
    ("2fa", "2FA/trustedcoin removed"),
    ("trustedcoin", "2FA/trustedcoin removed"),
    ("timelock", "timelock_recovery plugin removed"),
    ("swapserver", "swapserver plugin removed"),
    ("submarine", "submarine swaps removed"),
    ("trezor", "hardware wallets removed (cannot sign PoS nTime txs)"),
    ("ledger", "hardware wallets removed (cannot sign PoS nTime txs)"),
    ("test_hww", "hardware wallets removed (cannot sign PoS nTime txs)"),
    ("test_parse_URI", "BIP21 scheme is 'chesscoin:' (upstream vectors use 'bitcoin:')"),
    ("test_bip21", "BIP21 scheme is 'chesscoin:' (upstream vectors use 'bitcoin:')"),
    ("test_invoice_from_payment_identifier", "BIP21 scheme is 'chesscoin:'"),
]


def pytest_collection_modifyitems(config, items):
    for item in items:
        nodeid = item.nodeid
        if "test_chesscoin.py" in nodeid:
            continue  # never skip the ChessCoin tests
        for key, reason in _SKIPS:
            if key in nodeid:
                item.add_marker(pytest.mark.skip(reason=f"ChessCoin fork: {reason}"))
                break
