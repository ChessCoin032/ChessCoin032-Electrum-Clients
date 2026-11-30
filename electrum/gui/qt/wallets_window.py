# ChessCoin Electrum: one main window for all wallets (like the BlueWallet based Android app).
#
# Total balance and a row of wallet cards are shown at the top; the selected wallet's usual
# Electrum window (tabs, status bar) is embedded below, and its menu bar is shown at the top.
# Every wallet file in the wallets folder gets a card; wallets that are not open show
# "Locked" (encrypted file) or "Closed", and open when their card is clicked.

import os
from typing import TYPE_CHECKING, Optional, Dict, List

from PyQt6.QtCore import Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QKeySequence, QDesktopServices
from PyQt6.QtCore import QUrl
from PyQt6.QtWidgets import (QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame,
                             QScrollArea, QStackedWidget, QMenuBar, QMenu, QFileDialog, QSizePolicy)

from electrum.i18n import _
from electrum.logging import Logger
from electrum.storage import WalletStorage
from electrum.util import get_new_wallet_name, standardize_path
from electrum.version import ELECTRUM_VERSION

from .util import read_QIcon

if TYPE_CHECKING:
    from . import ElectrumGui
    from .main_window import ElectrumWindow
    from electrum.wallet import Abstract_Wallet


APP_NAME = "ChessCoin Electrum"
OFFICIAL_WEBSITE = "https://chesscoin032.github.io/"
CONFIG_KEY_GEOMETRY = 'gui_qt_wallets_window_geometry'


def wallet_type_label(wallet: 'Abstract_Wallet') -> str:
    """Same wallet type names as the Android app."""
    from electrum import keystore
    from electrum.wallet import Imported_Wallet, Multisig_Wallet
    if isinstance(wallet, Multisig_Wallet):
        return _('Multisig Vault')
    if isinstance(wallet, Imported_Wallet):
        if wallet.is_watching_only():
            return _('Imported Watch-only')
        return _('Imported Legacy (P2PKH)')
    ks = wallet.get_keystore()
    label = _('HD Legacy (P2PKH)')
    if isinstance(ks, keystore.Old_KeyStore):
        label = _('Legacy Electrum (old seed)')
    elif isinstance(ks, keystore.BIP32_KeyStore):
        prefix = (ks.get_derivation_prefix() or 'm').rstrip('/')
        if prefix in ('m', ''):
            label = _('HD Legacy Electrum (BIP32 P2PKH)')
        elif prefix.startswith('m/44'):
            label = _('HD Legacy (BIP44 P2PKH)')
    if wallet.is_watching_only():
        label += ' - ' + _('watch-only')
    return label


def wallet_fingerprint(db) -> Optional[tuple]:
    """Identity of a wallet's coins, from its WalletDB: two wallet files with the same
    fingerprint (same master public key(s), or same imported addresses) are the same wallet."""
    try:
        wtype = db.get('wallet_type')
        if wtype == 'imported':
            addrs = db.get('addresses') or {}
            return ('imported', frozenset(addrs.keys())) if addrs else None
        if wtype == 'standard':
            ks = db.get('keystore') or {}
            mpk = ks.get('xpub') or ks.get('mpk')
            return ('hd', mpk) if mpk else None
        # multisig ("2of3") and others: all cosigner master public keys
        mpks = []
        for k, v in db.data.items():
            if isinstance(k, str) and k.startswith('x') and k.endswith('/') and hasattr(v, 'get'):
                mpk = v.get('xpub') or v.get('mpk')
                if mpk:
                    mpks.append(mpk)
        return ('multi', wtype, tuple(sorted(mpks))) if mpks else None
    except Exception:
        return None


def file_fingerprint(path: str) -> Optional[tuple]:
    """Fingerprint of a closed wallet file, if it can be read without a password."""
    from electrum.wallet_db import WalletDB
    try:
        storage = WalletStorage(path)
        if not storage.file_exists() or storage.is_encrypted():
            return None
        db = WalletDB(storage.read(), storage=None, upgrade=True)
        return wallet_fingerprint(db)
    except Exception:
        return None


class WalletCard(QFrame):
    clicked = pyqtSignal(str)
    context_menu_requested = pyqtSignal(str, object)

    STYLE = """
        QFrame#walletCard {{ background: {bg}; border: 2px solid {border}; border-radius: 12px; }}
        QLabel {{ color: {fg}; background: transparent; border: none; }}
    """

    def __init__(self, path: str, parent=None):
        super().__init__(parent)
        self.path = path
        self.setObjectName('walletCard')
        self.setFixedSize(230, 112)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        vbox = QVBoxLayout(self)
        vbox.setContentsMargins(14, 10, 14, 10)
        vbox.setSpacing(2)
        self.type_label = QLabel()
        self.type_label.setStyleSheet('font-size: 11px;')
        self.name_label = QLabel()
        self.name_label.setStyleSheet('font-size: 13px; font-weight: bold;')
        self.balance_label = QLabel()
        self.balance_label.setStyleSheet('font-size: 18px; font-weight: bold;')
        self.status_label = QLabel()
        self.status_label.setStyleSheet('font-size: 11px;')
        for w in (self.type_label, self.name_label, self.balance_label, self.status_label):
            w.setTextInteractionFlags(Qt.TextInteractionFlag.NoTextInteraction)
            vbox.addWidget(w)
        vbox.addStretch(1)
        self._state = None

    def set_info(self, *, name: str, type_text: str, balance_text: str, status_text: str,
                 is_open: bool, selected: bool):
        def elide(label: QLabel, text: str):
            fm = label.fontMetrics()
            label.setText(fm.elidedText(text, Qt.TextElideMode.ElideRight, self.width() - 30))
            label.setToolTip(text if label.text() != text else '')
        elide(self.name_label, name)
        elide(self.type_label, type_text)
        elide(self.balance_label, balance_text)
        elide(self.status_label, status_text)
        state = (is_open, selected)
        if state != self._state:
            self._state = state
            if is_open:
                bg, fg = '#2b2f36', '#ffffff'
            else:
                bg, fg = '#5b6170', '#e8eaef'
            border = '#0a84ff' if selected else bg
            self.setStyleSheet(self.STYLE.format(bg=bg, fg=fg, border=border))

    def mouseReleaseEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton and self.rect().contains(event.position().toPoint()):
            self.clicked.emit(self.path)
        super().mouseReleaseEvent(event)

    def contextMenuEvent(self, event):
        self.context_menu_requested.emit(self.path, event.globalPos())


class AddWalletCard(QFrame):
    clicked = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName('addWalletCard')
        self.setFixedSize(230, 112)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setStyleSheet("""
            QFrame#addWalletCard { border: 2px dashed palette(mid); border-radius: 12px; }
            QLabel { background: transparent; border: none; }
        """)
        vbox = QVBoxLayout(self)
        vbox.setContentsMargins(14, 10, 14, 10)
        title = QLabel(_('Add a wallet'))
        title.setStyleSheet('font-size: 16px; font-weight: bold;')
        sub = QLabel(_("It's free, and you can create as many as you like."))
        sub.setWordWrap(True)
        sub.setStyleSheet('font-size: 11px;')
        vbox.addWidget(title)
        vbox.addWidget(sub)
        vbox.addStretch(1)
        self.setToolTip(_('Create a new wallet or import one'))

    def mouseReleaseEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton and self.rect().contains(event.position().toPoint()):
            self.clicked.emit()
        super().mouseReleaseEvent(event)


class WalletsWindow(QMainWindow, Logger):
    """Top-level window holding all wallet windows (see module docstring)."""

    def __init__(self, gui_object: 'ElectrumGui'):
        QMainWindow.__init__(self)
        Logger.__init__(self)
        self.gui_object = gui_object
        self.config = gui_object.config
        self.is_closed = False
        self._windows = {}  # type: Dict[str, ElectrumWindow]  # path -> window
        self._cards = {}  # type: Dict[str, WalletCard]
        self._encrypted_cache = {}  # path -> (mtime, is_encrypted)
        self._fp_cache = {}  # path -> (mtime, fingerprint) of closed wallet files
        self._current_path = None  # type: Optional[str]

        self.setWindowIcon(read_QIcon("electrum.png"))
        self.setWindowTitle(f"{APP_NAME} {ELECTRUM_VERSION}")
        self.setMinimumSize(700, 560)

        central = QWidget()
        vbox = QVBoxLayout(central)
        vbox.setContentsMargins(0, 0, 0, 0)
        vbox.setSpacing(0)

        # menu bar of the selected wallet (each wallet window keeps its own menu bar)
        self.menu_stack = QStackedWidget()
        self.menu_stack.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)
        self.default_menubar = self._create_default_menubar()
        self.menu_stack.addWidget(self.default_menubar)
        vbox.addWidget(self.menu_stack)

        # total balance + wallet cards
        header = QWidget()
        hvbox = QVBoxLayout(header)
        hvbox.setContentsMargins(12, 8, 12, 8)
        hvbox.setSpacing(4)
        self.total_caption = QLabel(_('Total Balance'))
        self.total_caption.setStyleSheet('font-size: 12px; color: palette(mid);')
        self.total_label = QLabel()
        self.total_label.setStyleSheet('font-size: 24px; font-weight: bold;')
        self.total_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        hvbox.addWidget(self.total_caption)
        hvbox.addWidget(self.total_label)
        self.cards_widget = QWidget()
        self.cards_layout = QHBoxLayout(self.cards_widget)
        self.cards_layout.setContentsMargins(0, 4, 0, 4)
        self.cards_layout.setSpacing(12)
        self.add_card = AddWalletCard()
        self.add_card.clicked.connect(self.new_wallet)
        self.cards_layout.addWidget(self.add_card)
        self.cards_layout.addStretch(1)
        self.cards_scroll = QScrollArea()
        self.cards_scroll.setWidgetResizable(True)
        self.cards_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.cards_scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.cards_scroll.setWidget(self.cards_widget)
        self.cards_scroll.setFixedHeight(112 + 8 + 20)  # cards + margins + horizontal scrollbar
        hvbox.addWidget(self.cards_scroll)
        vbox.addWidget(header)

        line = QFrame()
        line.setFrameShape(QFrame.Shape.HLine)
        line.setFrameShadow(QFrame.Shadow.Sunken)
        vbox.addWidget(line)

        # selected wallet (embedded ElectrumWindow) or a placeholder
        self.wallet_stack = QStackedWidget()
        self.placeholder = QLabel(_('Select a wallet above, or add a new one.'))
        self.placeholder.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.placeholder.setStyleSheet('font-size: 14px; color: palette(mid);')
        self.wallet_stack.addWidget(self.placeholder)
        vbox.addWidget(self.wallet_stack, 1)

        self.setCentralWidget(central)
        self._restore_geometry()

        self.timer = QTimer(self)
        self.timer.setInterval(2000)
        self.timer.timeout.connect(self.refresh)
        self.timer.start()
        self.refresh()

    # ---- menus ----
    def _create_default_menubar(self) -> QMenuBar:
        """Menu bar shown while no wallet is selected."""
        menubar = QMenuBar()
        menubar.setNativeMenuBar(False)
        file_menu = menubar.addMenu(_("&File"))
        file_menu.addAction(_("&Open"), self.open_wallet_file).setShortcut(QKeySequence.StandardKey.Open)
        file_menu.addAction(_("&New/Restore"), self.new_wallet).setShortcut(QKeySequence.StandardKey.New)
        file_menu.addSeparator()
        file_menu.addAction(_("&Quit"), self.close)
        help_menu = menubar.addMenu(_("&Help"))
        help_menu.addAction(_("&Official website"), lambda: QDesktopServices.openUrl(QUrl(OFFICIAL_WEBSITE)))
        return menubar

    # ---- wallet windows ----
    def add_wallet_window(self, window: 'ElectrumWindow'):
        path = self._path_of(window)
        self._windows[path] = window
        self.wallet_stack.addWidget(window)
        menubar = getattr(window, 'embedded_menubar', None)
        if menubar is not None:
            self.menu_stack.addWidget(menubar)
        window.windowTitleChanged.connect(lambda _t, w=window: self._update_title())
        self.refresh()
        self.select_wallet(path)

    def remove_wallet_window(self, window: 'ElectrumWindow'):
        path = self._path_of(window)
        if self._windows.get(path) is window:
            del self._windows[path]
        menubar = getattr(window, 'embedded_menubar', None)
        if menubar is not None and self.menu_stack.indexOf(menubar) >= 0:
            self.menu_stack.removeWidget(menubar)
        if self.wallet_stack.indexOf(window) >= 0:
            self.wallet_stack.removeWidget(window)
        window.setParent(None)
        window.deleteLater()
        if self._current_path == path:
            self._current_path = None
            # select another open wallet, in card order
            others = [p for p in self._card_paths() if p in self._windows]
            if others:
                self.select_wallet(others[0])
            else:
                self.wallet_stack.setCurrentWidget(self.placeholder)
                self.menu_stack.setCurrentWidget(self.default_menubar)
                self._update_title()
        self.refresh()

    def select_wallet(self, path: str):
        window = self._windows.get(path)
        if window is None:
            return
        self._current_path = path
        self.wallet_stack.setCurrentWidget(window)
        menubar = getattr(window, 'embedded_menubar', None)
        self.menu_stack.setCurrentWidget(menubar if menubar is not None else self.default_menubar)
        self.menu_stack.setFixedHeight(self.menu_stack.currentWidget().sizeHint().height())
        try:
            self.config.CURRENT_WALLET = path  # open this wallet first next time
        except Exception:
            pass
        self._update_title()
        self.refresh()
        card = self._cards.get(path)
        if card is not None:
            self.cards_scroll.ensureWidgetVisible(card)

    def current_window(self) -> Optional['ElectrumWindow']:
        return self._windows.get(self._current_path) if self._current_path else None

    def bring_wallet_to_top(self, window: 'ElectrumWindow'):
        self.select_wallet(self._path_of(window))
        self.bring_to_top()

    def bring_to_top(self):
        self.show()
        self.setWindowState(self.windowState() & ~Qt.WindowState.WindowMinimized)
        self.raise_()
        self.activateWindow()

    def is_hidden(self) -> bool:
        return self.isMinimized() or self.isHidden()

    def show_or_hide(self):
        if self.is_hidden():
            self.bring_to_top()
        else:
            self.hide()

    # ---- actions ----
    def _wallet_folder(self) -> str:
        return os.path.abspath(self.config.get_datadir_wallet_path())

    def new_wallet(self):
        try:
            folder = self._wallet_folder()
            path = os.path.join(folder, get_new_wallet_name(folder))
        except OSError as e:
            self.logger.exception('')
            path = self.config.get_fallback_wallet_path()
        self.gui_object.start_new_window(path, uri=None, force_wizard=True)

    def open_wallet_file(self):
        try:
            folder = self._wallet_folder()
        except FileNotFoundError:
            folder = ''
        filename, __ = QFileDialog.getOpenFileName(self, _("Select your wallet file"), folder)
        if filename:
            self.gui_object.new_window(filename)

    def on_card_clicked(self, path: str):
        if path in self._windows:
            self.select_wallet(path)
        else:
            # open it (asks for the password if the wallet file is encrypted)
            self.gui_object.new_window(path)

    def on_card_context_menu(self, path: str, pos):
        menu = QMenu(self)
        if path in self._windows:
            menu.addAction(_("Show"), lambda: self.select_wallet(path))
            menu.addAction(_("Close wallet"), lambda: self._windows[path].close() if path in self._windows else None)
        else:
            menu.addAction(_("Open"), lambda: self.gui_object.new_window(path))
        menu.exec(pos)

    def autoload_wallets(self):
        """At startup, open the wallets in the folder that need no password (encrypted
        wallets stay 'Locked' until their card is clicked). One wallet per event-loop turn."""
        keep = [self._current_path]  # wallet to keep selected (the first one opened, if none yet)
        todo = [p for p in self._card_paths() if p not in self._windows]

        def step():
            if self.is_closed:
                return
            while todo:
                p = todo.pop(0)
                if p in self._windows or self._is_encrypted(p) is not False:
                    continue
                try:
                    wallet = self.gui_object.daemon.load_wallet(p, None)
                except Exception as e:  # needs upgrade/password/etc: user opens it by clicking
                    self.logger.info(f"not auto-opening {os.path.basename(p)}: {e!r}")
                    continue
                if wallet and not self.gui_object.get_window_for_wallet(wallet):
                    try:
                        self.gui_object._create_window_for_wallet(wallet)
                    except Exception:
                        self.logger.exception(f"could not open {os.path.basename(p)}")
                    if keep[0] is None:
                        keep[0] = p
                    if keep[0] in self._windows:
                        self.select_wallet(keep[0])  # keep the wallet the user started with selected
                    QTimer.singleShot(0, step)
                    return
            self.refresh()
        step()

    # ---- cards ----
    def _path_of(self, window: 'ElectrumWindow') -> str:
        return standardize_path(window.wallet.storage.get_path())

    def _folder_wallet_paths(self) -> List[str]:
        try:
            folder = self._wallet_folder()
            names = os.listdir(folder)
        except OSError:
            return []
        paths = []
        for name in names:
            if name.startswith('.') or name.endswith(('.tmp', '.lock', '~')):
                continue
            p = os.path.join(folder, name)
            if os.path.isfile(p):
                paths.append(standardize_path(p))
        return paths

    def _card_paths(self) -> List[str]:
        paths = set(self._folder_wallet_paths()) | set(self._windows.keys())
        return sorted(paths, key=lambda p: (os.path.basename(p).lower(), p))

    def find_duplicate(self, wallet: 'Abstract_Wallet') -> Optional[str]:
        """Path of another wallet in the list that is the same wallet (same keys), or None.
        Encrypted wallets that are not open cannot be checked (their file is unreadable)."""
        fp = wallet_fingerprint(wallet.db)
        if fp is None:
            return None
        own = standardize_path(wallet.storage.get_path())
        for p in self._card_paths():
            if p == own:
                continue
            w = self._windows.get(p)
            other = wallet_fingerprint(w.wallet.db) if w is not None else self._file_fingerprint(p)
            if other == fp:
                return p
        return None

    def _file_fingerprint(self, path: str) -> Optional[tuple]:
        try:
            mtime = os.path.getmtime(path)
        except OSError:
            return None
        cached = self._fp_cache.get(path)
        if cached and cached[0] == mtime:
            return cached[1]
        fp = file_fingerprint(path)
        self._fp_cache[path] = (mtime, fp)
        return fp

    def _is_encrypted(self, path: str) -> Optional[bool]:
        try:
            mtime = os.path.getmtime(path)
        except OSError:
            return None
        cached = self._encrypted_cache.get(path)
        if cached and cached[0] == mtime:
            return cached[1]
        try:
            enc = WalletStorage(path).is_encrypted()
        except Exception:
            enc = None
        self._encrypted_cache[path] = (mtime, enc)
        return enc

    def refresh(self):
        if self.is_closed:
            return
        paths = self._card_paths()
        # remove cards of deleted wallets
        for p in list(self._cards):
            if p not in paths:
                card = self._cards.pop(p)
                self.cards_layout.removeWidget(card)
                card.setParent(None)
                card.deleteLater()
        # add new cards, keep order
        for i, p in enumerate(paths):
            card = self._cards.get(p)
            if card is None:
                card = WalletCard(p)
                card.clicked.connect(self.on_card_clicked)
                card.context_menu_requested.connect(self.on_card_context_menu)
                self._cards[p] = card
            if self.cards_layout.indexOf(card) != i:
                self.cards_layout.removeWidget(card)
                self.cards_layout.insertWidget(i, card)
        # contents
        total = 0
        n_closed = 0
        cfg = self.config
        counted = {}  # fingerprint -> name of the wallet counted in the total
        for p in paths:
            card = self._cards[p]
            window = self._windows.get(p)
            name = os.path.basename(p)
            if window is not None:
                wallet = window.wallet
                fp = wallet_fingerprint(wallet.db)
                same_as = counted.get(fp) if fp is not None else None
                try:
                    c, u, x = wallet.get_balance()[:3]
                    amount = c + u + x
                    if same_as is None:  # the same wallet opened twice is counted once
                        total += amount
                        if fp is not None:
                            counted[fp] = name
                    balance_text = cfg.format_amount_and_units(amount)
                except Exception:
                    balance_text = '-'
                try:
                    synced = wallet.is_up_to_date()
                except Exception:
                    synced = True
                net = window.network
                if net is None or not net.is_connected():
                    status = _('Offline')
                elif not synced:
                    status = _('Synchronizing...')
                else:
                    status = _('Up to date')
                if same_as is not None:
                    status = _('Duplicate of {}').format(same_as)
                try:
                    type_text = wallet_type_label(wallet)
                except Exception:
                    type_text = ''
                card.set_info(name=name, type_text=type_text, balance_text=balance_text,
                              status_text=status, is_open=True, selected=(p == self._current_path))
                card.setToolTip(_('Same wallet (same keys) as {}: not counted again in the total balance.').format(same_as)
                                if same_as is not None else '')
            else:
                n_closed += 1
                enc = self._is_encrypted(p)
                if enc:
                    balance_text, status = _('Locked'), _('Click to unlock')
                else:
                    balance_text, status = _('Closed'), _('Click to open')
                card.set_info(name=name, type_text=_('Wallet'), balance_text=balance_text,
                              status_text=status, is_open=False, selected=False)
                card.setToolTip('')
        self.placeholder.setText(_('Select a wallet above, or add a new one.') if paths else
                                 _("No wallets yet. Click 'Add a wallet' to create or import one."))
        self.total_label.setText(cfg.format_amount_and_units(total))
        caption = _('Total Balance')
        if n_closed:
            caption += '  ' + _('(open wallets)')
        self.total_caption.setText(caption)

    def _update_title(self):
        w = self.current_window()
        title = w.windowTitle() if w is not None else ''
        self.setWindowTitle(title or f"{APP_NAME} {ELECTRUM_VERSION}")

    # ---- geometry / close ----
    def _restore_geometry(self):
        g = self.config.get(CONFIG_KEY_GEOMETRY)
        try:
            x, y, w, h = [int(v) for v in g]
            screen = self.gui_object.app.primaryScreen().availableGeometry()
            if screen.contains(x, y) and w >= 400 and h >= 300:
                self.setGeometry(x, y, w, h)
            else:
                raise ValueError()
        except Exception:
            self.resize(980, 680)

    def closeEvent(self, event):
        # close every wallet (each may refuse, e.g. an ongoing operation warning)
        selected = self._current_path
        for window in list(self._windows.values()):
            if not window.close():
                event.ignore()
                return
        # closing wallets moves config.CURRENT_WALLET to another open wallet: keep the selected one
        if selected and os.path.exists(selected):
            try:
                self.config.CURRENT_WALLET = selected
            except Exception:
                pass
        try:
            self.config.GUI_QT_WINDOW_IS_MAXIMIZED = self.isMaximized()
            if not self.isMaximized():
                g = self.geometry()
                self.config.set_key(CONFIG_KEY_GEOMETRY, [g.x(), g.y(), g.width(), g.height()])
        except Exception:
            self.logger.exception('')
        self.is_closed = True
        self.timer.stop()
        event.accept()
