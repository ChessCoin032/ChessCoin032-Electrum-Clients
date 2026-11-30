import os as _os
import sys as _sys

# ChessCoin Electrum (based on upstream Electrum 4.8.2).
# As in 1.0.x, the 4th number identifies the platform build.
ELECTRUM_APP_VERSION = '1.0.3'
ELECTRUM_VERSION_WINDOWS = ELECTRUM_APP_VERSION + '.1'
ELECTRUM_VERSION_LINUX = ELECTRUM_APP_VERSION + '.2'
ELECTRUM_VERSION_MACOS = ELECTRUM_APP_VERSION + '.3'
ELECTRUM_VERSION_ANDROID = ELECTRUM_APP_VERSION + '.4'
APK_VERSION = ELECTRUM_VERSION_ANDROID


def _platform_version() -> str:
    if 'ANDROID_DATA' in _os.environ:
        return ELECTRUM_VERSION_ANDROID
    if _sys.platform == 'win32':
        return ELECTRUM_VERSION_WINDOWS
    if _sys.platform == 'darwin':
        return ELECTRUM_VERSION_MACOS
    if _sys.platform.startswith('linux'):
        return ELECTRUM_VERSION_LINUX
    return ELECTRUM_VERSION_ANDROID  # other platforms (as in 1.0.x)


ELECTRUM_VERSION = _platform_version()  # version of the running app, e.g. 1.0.3.1 on Windows

PROTOCOL_VERSION_MIN = '1.4'     # electrum protocol
PROTOCOL_VERSION_MAX = '1.6'

# The hash of the mnemonic seed must begin with this
SEED_PREFIX        = '01'      # Standard wallet
SEED_PREFIX_SW     = '100'     # Segwit wallet
SEED_PREFIX_2FA    = '101'     # Two-factor authentication
SEED_PREFIX_2FA_SW = '102'     # Two-factor auth, using segwit


def seed_prefix(seed_type):
    if seed_type == 'standard':
        return SEED_PREFIX
    elif seed_type == 'segwit':
        return SEED_PREFIX_SW
    elif seed_type == '2fa':
        return SEED_PREFIX_2FA
    elif seed_type == '2fa_segwit':
        return SEED_PREFIX_2FA_SW
    raise Exception(f"unknown seed_type: {seed_type!r}")
