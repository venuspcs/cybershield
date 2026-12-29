"""CyberShield window (PyQt6). AIME design: opens to About with the Donate section on first run only (1.4.1); Donate button always in the bottom right.
The window never runs as root: one sign-in at launch starts the root helper (root.py) for the whole session."""
import html, os, re, sys, threading, time
from PyQt6.QtCore import Qt, QTimer, QUrl, QObject, QProcess, QFileSystemWatcher, QPoint, QRect, QSize, pyqtSignal
from PyQt6.QtGui import QDesktopServices, QIcon, QPixmap, QGuiApplication
from PyQt6.QtWidgets import (QApplication, QCheckBox, QComboBox, QFileDialog, QFormLayout, QHBoxLayout, QLabel, QLineEdit, QMainWindow,
                             QMessageBox, QPlainTextEdit, QProgressBar, QPushButton, QScrollArea, QTabWidget, QTimeEdit, QListWidget, QListWidgetItem,
                             QTableWidget, QTableWidgetItem, QHeaderView, QVBoxLayout, QWidget, QAbstractItemView, QGroupBox, QSplitter, QInputDialog, QLayout, QSizePolicy)
from PyQt6.QtCore import QTime
from . import (APP_ID, APP_NAME, VERSION, BUILD_LABEL, DONATE_URL, SOURCE_URL, BUG_URL, SITE_URL, PROTON_DOWNLOADS_URL, PROTON_SIGNUP_URL,
               settings as S, host, root, clamav, quarantine, firewall, intrusion, rootkit, vpn, linkcheck, linkguard, components, autostart, reports, risk, watcher,
               threatfeed, threatmem)
from .paths import asset, data_dir, downloads_dir
from .sections import VerticalSection, scroll_vertical

# 1.4.1: Light/Dark theme support that follows the system (KDE kdeglobals, GTK, Windows, Qt color scheme), with live switching,
# and first-run-only About/Donate (later launches open the Status tab). Same behavior Cyberdeck OS 2.0 added to CyberShield.
COLORS = {
    'dark': dict(
        mode='dark', bg='#0d1117', panel='#161b22', panel2='#1f2630', line='#30363d', line_strong='#48535f',
        text='#e6edf3', dim='#9fb1be', accent='#2dd4bf', accent_dk='#14b8a6', on_primary='#04221d',
        warn='#f2c14e', bad='#ff7b72', info='#79c0ff', sel_fg='#04221d', focus='#58a6ff',
        donate_bg='#f2b01e', donate_fg='#111827', donate_border='#d9970c',
    ),
    'light': dict(
        mode='light', bg='#f6f8fa', panel='#ffffff', panel2='#eaf0f4', line='#cbd5e1', line_strong='#94a3b8',
        text='#111827', dim='#475569', accent='#006e58', accent_dk='#005645', on_primary='#ffffff',
        warn='#8a5200', bad='#b3261e', info='#0b5fff', sel_fg='#ffffff', focus='#0b5fff',
        donate_bg='#f2b01e', donate_fg='#111827', donate_border='#b87b00',
    ),
    'high': dict(
        mode='high', bg='#000000', panel='#000000', panel2='#121212', line='#ffffff', line_strong='#ffffff',
        text='#ffffff', dim='#e6e6e6', accent='#00ffff', accent_dk='#00d4d4', on_primary='#000000',
        warn='#ffd400', bad='#ff6b6b', info='#66d9ff', sel_fg='#000000', focus='#ffd400',
        donate_bg='#ffd400', donate_fg='#000000', donate_border='#ffffff',
    ),
}
COLORS['normal'] = COLORS['dark']
RISK_COLORS = {risk.HIGH: '#ff7b72', risk.MEDIUM: '#f2c14e', risk.LOW: '#79c0ff', risk.SAFE: '#2dd4bf'}


def risk_colors(c=None):
    c = c or COLORS['dark']
    return {risk.HIGH: c['bad'], risk.MEDIUM: c['warn'], risk.LOW: c['info'], risk.SAFE: c['accent']}


def font_scale():
    try:
        v = float(os.environ.get('CYBERSHIELD_FONT_SCALE', '1.0'))
        return max(0.8, min(2.5, v))
    except (ValueError, TypeError):
        return 1.0


def _windows_theme():
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\Themes\Personalize') as k:
            v, _ = winreg.QueryValueEx(k, 'AppsUseLightTheme')
        return 'light' if int(v) else 'dark'
    except Exception:
        return None


def detect_system_theme():
    if sys.platform == 'win32':
        w = _windows_theme()
        if w:
            return w
    cfg = os.environ.get('XDG_CONFIG_HOME') or os.path.join(os.path.expanduser('~'), '.config')
    kde = os.path.join(cfg, 'kdeglobals')
    try:
        section = ''
        with open(kde, encoding='utf-8', errors='replace') as fh:
            for raw in fh:
                line = raw.strip()
                if line.startswith('[') and line.endswith(']'):
                    section = line[1:-1]
                elif '=' in line and section in ('General', 'UiSettings'):
                    k, v = line.split('=', 1)
                    if k.strip() == 'ColorScheme':
                        lv = v.strip().lower()
                        if any(tok in lv for tok in ('light', 'daybreak', 'classic')):
                            return 'light'
                        if any(tok in lv for tok in ('dark', 'night')):
                            return 'dark'
    except OSError:
        pass
    for gdir in ('gtk-3.0', 'gtk-4.0'):
        try:
            with open(os.path.join(cfg, gdir, 'settings.ini'), encoding='utf-8', errors='replace') as fh:
                for raw in fh:
                    line = raw.strip().lower()
                    if line.startswith('gtk-application-prefer-dark-theme'):
                        val = line.split('=', 1)[1].strip()
                        if val in ('0', 'false', 'no'):
                            return 'light'
                        if val in ('1', 'true', 'yes'):
                            return 'dark'
        except OSError:
            pass
    try:
        cs = QGuiApplication.styleHints().colorScheme()
        if cs == Qt.ColorScheme.Light:
            return 'light'
        if cs == Qt.ColorScheme.Dark:
            return 'dark'
    except Exception:
        pass
    return 'dark'


def resolve_colors(pref=None):
    if pref in ('light', 'dark', 'high'):
        return COLORS[pref]
    return COLORS[detect_system_theme()]


def _first_run_about():
    """True only the first time CyberShield opens for this user (shows About/Donate once); later launches open Status."""
    flag = os.path.join(data_dir(), 'about_seen')
    try:
        os.lstat(flag)
        return False
    except FileNotFoundError:
        pass
    except OSError:
        return True
    try:
        os.makedirs(data_dir(), mode=0o700, exist_ok=True)
        fd = os.open(flag, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
        try:
            os.write(fd, b'1\n')
        finally:
            os.close(fd)
    except OSError:
        pass
    return True
NFT_TEMPLATE = '''table inet cybershield {
  # Your own nftables rules. They live in their own table, so ufw and fail2ban keep working.
  # Example: drop everything from one address
  # set blocked4 { type ipv4_addr; flags interval; elements = { 203.0.113.5 } }
  chain input {
    type filter hook input priority filter - 5; policy accept;
    # ip saddr @blocked4 drop
  }
}
'''
ADMIN_OFF = 'Admin features are off for this session because the sign-in at launch was cancelled. Close and reopen CyberShield to turn them on.'


def qss(c, scale=None):
    sc = font_scale() if scale is None else scale
    fs_caption = max(11, round(12 * sc))
    fs_body = max(13, round(14 * sc))
    fs_sub = max(15, round(16 * sc))
    fs_title = max(18, round(20 * sc))
    fs_hero = max(22, round(24 * sc))
    pad_v = max(6, round(8 * sc))
    pad_h = max(10, round(14 * sc))
    min_h = max(34, round(36 * sc))
    return f'''
QWidget {{
    background: {c['bg']};
    color: {c['text']};
    font-family: system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    font-size: {fs_body}px;
}}
#topBar {{
    background: {c['panel']};
    border-bottom: 1px solid {c['line']};
}}
#appTitle {{
    background: transparent;
    color: {c['text']};
    font-size: {fs_sub}px;
    font-weight: 700;
}}
#appVersion {{
    background: transparent;
    color: {c['dim']};
    font-size: {fs_caption}px;
}}
QTabWidget::pane {{
    border: 1px solid {c['line']};
    background: {c['bg']};
    top: -1px;
}}
QTabBar::tab {{
    background: {c['panel']};
    color: {c['dim']};
    padding: {pad_v}px {pad_h}px;
    margin-right: 2px;
    border: 1px solid {c['line']};
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
    min-height: {max(24, round(24 * sc))}px;
}}
QTabBar::tab:hover {{
    color: {c['text']};
    background: {c['panel2']};
}}
QTabBar::tab:selected {{
    background: {c['panel2']};
    color: {c['accent']};
    font-weight: 600;
    border-bottom: 3px solid {c['accent']};
}}
QTabBar::tab:focus {{
    border: 2px solid {c['focus']};
}}
#sectionGrip {{
    background: {c['panel2']};
    border-bottom: 2px solid {c['line_strong']};
    border-radius: 4px;
}}
#sectionGrip:hover {{
    border-bottom-color: {c['accent']};
}}
#sectionGrip:focus {{
    border: 2px solid {c['focus']};
}}
QPushButton {{
    background: {c['panel2']};
    color: {c['text']};
    border: 1px solid {c['line_strong']};
    border-radius: 6px;
    padding: {pad_v}px {pad_h}px;
    min-height: {min_h - 16}px;
    font-weight: 500;
}}
QPushButton:hover {{
    border-color: {c['accent']};
    color: {c['accent']};
    background: {c['panel']};
}}
QPushButton:pressed {{
    background: {c['line']};
}}
QPushButton:focus {{
    border: 2px solid {c['focus']};
}}
QPushButton:disabled {{
    color: {c['dim']};
    background: {c['panel']};
    border-color: {c['line']};
}}
QPushButton[role="primary"] {{
    background: {c['accent']};
    color: {c['on_primary']};
    border: 1px solid {c['accent_dk']};
    font-weight: 600;
}}
QPushButton[role="primary"]:hover {{
    background: {c['accent_dk']};
    color: {c['on_primary']};
    border-color: {c['accent']};
}}
QPushButton[role="primary"]:focus {{
    border: 2px solid {c['focus']};
}}
QPushButton[role="danger"] {{
    background: {c['panel2']};
    color: {c['bad']};
    border: 1px solid {c['bad']};
    font-weight: 600;
}}
QPushButton[role="danger"]:hover {{
    background: {c['bad']};
    color: {c['on_primary']};
}}
QPushButton[role="danger"]:focus {{
    border: 2px solid {c['focus']};
}}
QPushButton#themeToggle {{
    background: {c['panel2']};
    color: {c['text']};
    border: 1px solid {c['line_strong']};
    border-radius: 6px;
    padding: {max(4, round(6 * sc))}px {pad_h}px;
    font-weight: 600;
}}
QPushButton#themeToggle:hover {{
    border-color: {c['accent']};
    color: {c['accent']};
}}
QPushButton#themeToggle:focus {{
    border: 2px solid {c['focus']};
}}
QPushButton#donateBtn {{
    background: {c['donate_bg']};
    color: {c['donate_fg']};
    border: 2px solid {c['donate_border']};
    border-radius: 8px;
    padding: {pad_v + 2}px {pad_h + 4}px;
    font-size: {fs_sub}px;
    font-weight: 700;
}}
QPushButton#donateBtn:hover {{
    border-color: {c['text']};
}}
QPushButton#donateBtn:focus {{
    border: 2px solid {c['focus']};
}}
QPushButton#donateStatusBtn {{
    background: {c['donate_bg']};
    color: {c['donate_fg']};
    border: 1px solid {c['donate_border']};
    border-radius: 6px;
    padding: 4px 12px;
    font-weight: 700;
}}
QPushButton#donateStatusBtn:focus {{
    border: 2px solid {c['focus']};
}}
QLabel#infoBox {{
    background: {c['panel']};
    color: {c['text']};
    border: 1px solid {c['line_strong']};
    border-left: 4px solid {c['accent']};
    border-radius: 8px;
    padding: 12px 16px;
}}
QLabel#donateCard {{
    background: {c['panel']};
    color: {c['text']};
    border: 2px solid {c['donate_border']};
    border-radius: 10px;
    padding: 16px;
}}
QLabel#aboutTitle {{
    font-size: {fs_hero}px;
    font-weight: 700;
    color: {c['text']};
}}
QLabel#aboutVersion {{
    font-size: {fs_body}px;
    color: {c['dim']};
}}
QLineEdit, QPlainTextEdit, QSpinBox, QComboBox, QListWidget, QTableWidget, QTimeEdit {{
    background: {c['panel']};
    color: {c['text']};
    border: 1px solid {c['line_strong']};
    border-radius: 6px;
    padding: {max(5, round(6 * sc))}px {max(8, round(10 * sc))}px;
}}
QLineEdit:focus, QPlainTextEdit:focus, QSpinBox:focus, QComboBox:focus, QListWidget:focus, QTableWidget:focus, QTimeEdit:focus {{
    border: 2px solid {c['focus']};
}}
QCheckBox {{
    spacing: 8px;
    padding: 4px 2px;
}}
QCheckBox:focus {{
    border: 2px solid {c['focus']};
    border-radius: 4px;
}}
QTableWidget {{
    gridline-color: {c['line']};
    alternate-background-color: {c['panel2']};
}}
QTableWidget::item {{
    padding: 6px 8px;
}}
QTableWidget::item:selected, QListWidget::item:selected {{
    background: {c['accent']};
    color: {c['sel_fg']};
}}
QHeaderView::section {{
    background: {c['panel2']};
    color: {c['text']};
    font-weight: 600;
    border: 1px solid {c['line']};
    padding: 8px 10px;
}}
QGroupBox {{
    background: {c['panel']};
    border: 1px solid {c['line']};
    border-radius: 8px;
    margin-top: {max(16, round(18 * sc))}px;
    padding: 16px 12px 12px 12px;
}}
QGroupBox::title {{
    color: {c['accent']};
    font-weight: 600;
    subcontrol-origin: margin;
    left: 12px;
    padding: 0 6px;
}}
QProgressBar {{
    background: {c['panel']};
    border: 1px solid {c['line_strong']};
    border-radius: 6px;
    text-align: center;
    min-height: 22px;
}}
QProgressBar::chunk {{
    background: {c['accent']};
    border-radius: 4px;
}}
QStatusBar {{
    background: {c['panel']};
    color: {c['dim']};
    border-top: 1px solid {c['line']};
    padding: 4px 8px;
}}
QScrollArea {{
    border: none;
    background: {c['bg']};
}}
'''

def open_url(u):
    QDesktopServices.openUrl(QUrl(u))


class Bridge(QObject):
    done = pyqtSignal(object, object)
    line = pyqtSignal(object, str)


class Job:
    """Streams a long non-root host command (scans) into callbacks without freezing the window."""
    def __init__(self, parent, argv, on_line, on_done):
        self.p = QProcess(parent); self.buf = ''; self.on_line = on_line; self.on_done = on_done; self.out = []
        self.p.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
        self.p.readyReadStandardOutput.connect(self._read)
        self.p.finished.connect(self._fin)
        self.p.errorOccurred.connect(lambda e: self._fin(127, None) if e == QProcess.ProcessError.FailedToStart else None)
        self.p.start(argv[0], argv[1:])

    def _read(self):
        self.buf += bytes(self.p.readAllStandardOutput()).decode('utf-8', 'replace')
        *lines, self.buf = self.buf.split('\n')
        for l in lines:
            self.out.append(l); self.on_line(l)

    def _fin(self, code, _status):
        if self.on_done is None:
            return
        self._read()
        if self.buf:
            self.out.append(self.buf); self.on_line(self.buf); self.buf = ''
        cb, self.on_done = self.on_done, None
        cb(code, '\n'.join(self.out))

    def running(self):
        return self.p.state() != QProcess.ProcessState.NotRunning

    def stop(self):
        if self.running():
            self.p.terminate()
            QTimer.singleShot(3000, lambda: self.p.kill() if self.running() else None)


def label(text, wrap=True, rich=False):
    l = QLabel(text); l.setWordWrap(wrap)
    if rich:
        l.setTextFormat(Qt.TextFormat.RichText); l.setOpenExternalLinks(True)
    return l


class FlowLayout(QLayout):
    """Responsive wrapping layout so button rows wrap cleanly at 320px/375px/768px and 200% text scaling."""
    def __init__(self, parent=None, margin=0, spacing=8):
        super().__init__(parent)
        self._items = []
        self._spacing = spacing
        self.setContentsMargins(margin, margin, margin, margin)

    def addItem(self, item):
        self._items.append(item)

    def count(self):
        return len(self._items)

    def itemAt(self, index):
        return self._items[index] if 0 <= index < len(self._items) else None

    def takeAt(self, index):
        return self._items.pop(index) if 0 <= index < len(self._items) else None

    def expandingDirections(self):
        return Qt.Orientation(0)

    def hasHeightForWidth(self):
        return True

    def heightForWidth(self, width):
        return self._do_layout(QRect(0, 0, max(1, width), 0), test_only=True)

    def setGeometry(self, rect):
        super().setGeometry(rect)
        self._do_layout(rect, test_only=False)

    def sizeHint(self):
        return self.minimumSize()

    def minimumSize(self):
        size = QSize()
        for item in self._items:
            size = size.expandedTo(item.minimumSize())
        m = self.contentsMargins()
        return size + QSize(m.left() + m.right(), m.top() + m.bottom())

    def _do_layout(self, rect, test_only):
        m = self.contentsMargins()
        eff = rect.adjusted(m.left(), m.top(), -m.right(), -m.bottom())
        x, y, line_h = eff.x(), eff.y(), 0
        sp = self._spacing
        for item in self._items:
            w_hint = item.sizeHint()
            w = min(w_hint.width(), max(60, eff.width())) if eff.width() > 0 else w_hint.width()
            h = item.heightForWidth(w) if item.hasHeightForWidth() else w_hint.height()
            if x > eff.x() and x + w > eff.right() + 1:
                x = eff.x()
                y = y + line_h + sp
                line_h = 0
            if not test_only:
                item.setGeometry(QRect(QPoint(x, y), QSize(w, h)))
            x = x + w + sp
            line_h = max(line_h, h)
        return y + line_h - rect.y() + m.bottom()


def box(text, color=None):
    l = label(text, rich=True)
    l.setObjectName('infoBox')
    return l


def table(headers):
    t = QTableWidget(0, len(headers)); t.setHorizontalHeaderLabels(headers)
    t.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive); t.horizontalHeader().setStretchLastSection(True)
    t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows); t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    t.setAlternatingRowColors(True)
    t.verticalHeader().setVisible(False); t.verticalHeader().setDefaultSectionSize(max(40, round(40 * font_scale()))); t.setWordWrap(True)
    return t


def fill(t, rows, colors=None):
    t.setRowCount(0)
    for i, r in enumerate(rows):
        t.insertRow(i)
        for j, v in enumerate(r):
            it = QTableWidgetItem(str(v))
            if colors and colors[i] and j == 0:
                from PyQt6.QtGui import QColor
                it.setForeground(QColor(colors[i]))
            t.setItem(i, j, it)
    t.resizeColumnsToContents()
    if t.columnCount():
        for j in range(t.columnCount() - 1):
            if t.columnWidth(j) > 340:
                t.setColumnWidth(j, 340)
    t.resizeRowsToContents()
    min_rh = max(36, round(38 * font_scale()))
    for i in range(t.rowCount()):
        if t.rowHeight(i) < min_rh:
            t.setRowHeight(i, min_rh)


def sec(key, widget, default=180, label=''):
    """AIME's resizable pane: the widget with a drag grip under it; height remembered between launches."""
    return VerticalSection(key, widget, default, label=label or key)


def hrow(*widgets, stretch=True):
    has_input = any(isinstance(w, (QLineEdit, QComboBox, QTimeEdit)) for w in widgets)
    if has_input and not stretch:
        h = FlowLayout(spacing=8)
        for w in widgets:
            if isinstance(w, QLineEdit):
                w.setMinimumWidth(180)
                w.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
            h.addWidget(w)
        return h
    h = FlowLayout(spacing=8)
    for w in widgets:
        h.addWidget(w)
    return h


def button(text, fn, tip='', role=None):
    b = QPushButton(text); b.clicked.connect(fn)
    if tip:
        b.setToolTip(tip)
    if role:
        b.setProperty('role', role)
    return b


class Window(QMainWindow):
    def __init__(self, screenshot_mode=False):
        super().__init__()
        self.s = S.load(); self.quitting = False; self.shot = screenshot_mode
        self.c = resolve_colors(self.s.get('theme'))
        self.bridge = Bridge(); self.bridge.done.connect(lambda cb, res: cb(res)); self.bridge.line.connect(lambda cb, l: cb(l))
        self.scan_job = None; self.status = {}; self.defs = None; self.comp_rows = []; self.busy = set()
        self.setWindowTitle('%s %s' % (APP_NAME, VERSION) + (' (%s)' % BUILD_LABEL if BUILD_LABEL else ''))
        scr = QGuiApplication.primaryScreen().availableGeometry()   # fit small/scaled screens so the bottom-right Donate button is never off-screen
        self.resize(min(1120, scr.width() - 40), min(760, scr.height() - 40))
        self.move(scr.center() - self.rect().center())
        icon = asset('icon.png')
        if icon:
            self.setWindowIcon(QIcon(icon))
        self.setMinimumSize(300, 420)
        root_w = QWidget(); root_l = QVBoxLayout(root_w); root_l.setContentsMargins(0, 0, 0, 0); root_l.setSpacing(0)
        top_bar = QWidget(); top_bar.setObjectName('topBar')
        tb_l = QHBoxLayout(top_bar); tb_l.setContentsMargins(16, 8, 16, 8); tb_l.setSpacing(8)
        if icon:
            sm_logo = QLabel(); sm_logo.setPixmap(QPixmap(icon).scaled(24, 24, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation))
            sm_logo.setStyleSheet('background: transparent;')
            tb_l.addWidget(sm_logo)
        title_lbl = QLabel(APP_NAME); title_lbl.setObjectName('appTitle'); tb_l.addWidget(title_lbl)
        ver_lbl = QLabel('v' + VERSION); ver_lbl.setObjectName('appVersion'); tb_l.addWidget(ver_lbl)
        tb_l.addStretch(1)
        self.theme_btn = QPushButton(self._theme_toggle_label())
        self.theme_btn.setObjectName('themeToggle')
        self.theme_btn.setAccessibleName('Switch color theme')
        self.theme_btn.clicked.connect(self.toggle_theme)
        tb_l.addWidget(self.theme_btn)
        root_l.addWidget(top_bar)
        self.tabs = QTabWidget(); self.tabs.setUsesScrollButtons(True); self.tabs.tabBar().setElideMode(Qt.TextElideMode.ElideNone)
        root_l.addWidget(self.tabs, 1)
        self.setCentralWidget(root_w)
        for b in self.builders():
            b()
        self._start_tab = 0 if (screenshot_mode or _first_run_about()) else 1   # 1.4.1: About/Donate on first run only, then Status
        self.tabs.setCurrentIndex(self._start_tab)
        don = QPushButton('\u2764 Donate'); don.setObjectName('donateStatusBtn')
        don.clicked.connect(lambda: self.tabs.setCurrentIndex(0)); self.statusBar().addPermanentWidget(don)   # always visible, bottom right
        self.sb = QLabel(''); self.statusBar().addWidget(self.sb)
        self.rtw = QFileSystemWatcher(self); self.rtw.fileChanged.connect(lambda _: self.refresh_rt_log())
        self.dlw = QFileSystemWatcher(self); self.dlw.directoryChanged.connect(self.vpn_dl_changed)
        self.show()
        QTimer.singleShot(0, lambda: self.tabs.setCurrentIndex(self._start_tab))
        self._setup_theme_watch()
        self.refresh_quarantine(); self.refresh_reports(); self.refresh_rt_log()
        if not screenshot_mode:
            QTimer.singleShot(250, self.start_admin)
            QTimer.singleShot(1500, self.ensure_background)
        else:
            QTimer.singleShot(200, self.after_admin)

    ABOUT_INTRO = ('One free app to protect this computer: Malware Detection with quarantine, a firewall you can read in plain language, '
                   'intrusion alerts with automatic blocking, rootkit checks with risk levels, Proton VPN free with split tunneling, '
                   'and a watch on your Downloads, USB drives and the links you open. No accounts, no subscriptions, no tracking. '
                   'CyberShield uses the trusted open-source tools on your computer (ClamAV, ufw, fail2ban, rkhunter) and installs any that are missing with one click.')

    def builders(self):
        return [self.build_about, self.build_status, self.build_scan, self.build_quarantine, self.build_reports, self.build_firewall,
                self.build_intrusion, self.build_rootkit, self.build_vpn, self.build_realtime, self.build_threatmem, self.build_settings]

    def _setup_theme_watch(self):
        cfg = os.environ.get('XDG_CONFIG_HOME') or os.path.join(os.path.expanduser('~'), '.config')
        self._tw = QFileSystemWatcher(self)
        for p in (cfg, os.path.join(cfg, 'kdeglobals'), os.path.join(cfg, 'gtk-3.0', 'settings.ini')):
            if os.path.exists(p):
                self._tw.addPath(p)
        self._tw.fileChanged.connect(lambda _p: QTimer.singleShot(80, self._apply_theme))
        self._tw.directoryChanged.connect(lambda _p: QTimer.singleShot(80, self._apply_theme))
        try:
            QGuiApplication.styleHints().colorSchemeChanged.connect(lambda _cs: self._apply_theme())
        except Exception:
            pass

    def _theme_toggle_label(self):
        return 'Dark Mode' if self.c.get('mode') == 'light' else 'Light Mode'

    def toggle_theme(self):
        target = 'dark' if self.c.get('mode') == 'light' else 'light'
        self.set_opt('theme', target)
        if hasattr(self, '_theme_combo'):
            self._theme_combo.blockSignals(True)
            self._theme_combo.setCurrentText(target)
            self._theme_combo.blockSignals(False)
        self._apply_theme()

    def _apply_theme(self):
        cfg = os.environ.get('XDG_CONFIG_HOME') or os.path.join(os.path.expanduser('~'), '.config')
        kde = os.path.join(cfg, 'kdeglobals')
        if hasattr(self, '_tw') and os.path.exists(kde) and kde not in self._tw.files():
            self._tw.addPath(kde)
        self.c = resolve_colors(self.s.get('theme'))
        if hasattr(self, 'theme_btn'):
            lbl = self._theme_toggle_label()
            self.theme_btn.setText(lbl)
            self.theme_btn.setToolTip('Switch to ' + lbl)
        app = QApplication.instance()
        if app is not None:
            app.setStyleSheet(qss(self.c))
        if hasattr(self, 'st_head') and hasattr(self, 'status') and self.status:
            try:
                self.refresh_status()
            except Exception:
                pass
        if hasattr(self, 'comp_table') and hasattr(self, 'comp_rows') and self.comp_rows:
            try:
                fill(self.comp_table, [(r['label'], r['state_text'], r['why']) for r in self.comp_rows],
                     [self.c['accent'] if r['ok'] else self.c['warn'] for r in self.comp_rows])
            except Exception:
                pass

    # ---------- helpers ----------
    def add_tab(self, w, name):
        sc = w if isinstance(w, QScrollArea) else scroll_vertical(w)
        self.tabs.addTab(sc, name)
        return sc

    def bg(self, fn, cb):
        def work():
            try:
                res = fn()
            except Exception as e:
                res = e
            self.bridge.done.emit(cb, res)
        threading.Thread(target=work, daemon=True).start()

    def liner(self, widget):
        return lambda l: self.bridge.line.emit(lambda x: widget.appendPlainText(x) if x.strip() else None, l)

    def say(self, text):
        self.sb.setText(text)

    def err(self, title, e):
        msg = str(e)
        if isinstance(e, root.NotAvailable):
            msg = ADMIN_OFF if root.CLIENT.state in ('cancelled', 'failed') else msg
        if self.shot:
            self.say('%s: %s' % (title, msg)); return
        QMessageBox.warning(self, title, msg)

    def need_admin(self):
        if root.ready():
            return True
        self.err('Admin features', ADMIN_OFF if root.CLIENT.state in ('cancelled', 'failed', 'ended') else 'Still starting the admin service; try again in a moment.')
        return False

    def pick_dir(self, title='Choose a folder'):
        return QFileDialog.getExistingDirectory(self, title, os.path.expanduser('~'), QFileDialog.Option.DontUseNativeDialog | QFileDialog.Option.ShowDirsOnly)

    def pick_file(self, title, filt='', start=None):
        return QFileDialog.getOpenFileName(self, title, start or os.path.expanduser('~'), filt, options=QFileDialog.Option.DontUseNativeDialog)[0]

    def log_event(self, text):
        try:
            with open(os.path.join(data_dir(), 'logs', 'cybershield.log'), 'a') as fh:
                fh.write('%s %s\n' % (time.strftime('%Y-%m-%d %H:%M:%S'), text))
        except OSError:
            pass

    # ---------- startup: one sign-in, definitions update, component check ----------
    def start_admin(self):
        self.say('Starting CyberShield\'s protection service...')
        self.adm_label.setText('Admin service: starting')
        root.CLIENT.start(on_state=lambda st: self.bridge.done.emit(lambda _s: self.after_admin(), st))

    def ask_install_helper(self):
        """First launch (or a new version): ask before installing the root-owned admin helper (1.2.0 security model)."""
        info = root.CLIENT.install or {}
        what = ('CyberShield needs to install its small admin helper as a root-owned file at %s (owner root, mode 0755). '
                'It is checked (owner, permissions and SHA-256 fingerprint) every time CyberShield starts, and it is the only thing '
                'that ever runs as administrator.' % root.HELPER_PATH) if info.get('why') == 'missing' else (
                'This version of CyberShield comes with an updated admin helper. CyberShield will replace %s with the new '
                'root-owned copy and check its SHA-256 fingerprint.' % root.HELPER_PATH)
        mb = QMessageBox(self); mb.setWindowTitle('Install the admin helper')
        mb.setIcon(QMessageBox.Icon.Warning if not info.get('trusted') else QMessageBox.Icon.Information)
        mb.setText(what + '\n\nYour computer will ask for your password (you may be asked twice: once to install, once to start it).')
        if info.get('note'):
            mb.setInformativeText(info['note'])
        yes = mb.addButton('Install helper', QMessageBox.ButtonRole.AcceptRole)
        mb.addButton('Not now (admin features off)', QMessageBox.ButtonRole.RejectRole)
        mb.exec()
        if mb.clickedButton() != yes:
            root.CLIENT.state = 'cancelled'; self.after_admin(); return
        self.adm_label.setText('Admin service: installing the admin helper')
        threading.Thread(target=root.CLIENT.install_and_start,
                         args=(lambda st: self.bridge.done.emit(lambda _s: self.after_admin(), st),), daemon=True).start()

    def after_admin(self):
        st = root.CLIENT.state
        if st == 'needs_install':
            if self.shot:
                self.adm_label.setText('Admin service: off (preview mode).'); return
            self.ask_install_helper(); return
        txt = {'ready': '\u2714 Admin service running for this session (no more sign-ins needed).', 'cancelled': '\u26a0 ' + ADMIN_OFF,
               'failed': '\u26a0 The admin service could not start: %s' % (root.CLIENT.error or 'unknown error'), 'ended': '\u26a0 The admin service stopped. Reopen CyberShield.',
               'off': 'Admin service: off (preview mode).', 'starting': 'Admin service: starting',
               'installing': 'Admin service: installing the admin helper'}.get(st, st)
        self.adm_label.setText(txt)
        if st in ('starting', 'installing'):
            return
        self.refresh_status()
        if st == 'ready':
            self.bg(lambda: (vpn.clear_split(), vpn.v6_clear()) if not [c for c in vpn.connections() if c['active']] else None, lambda _r: None)   # remove stale skip-the-VPN rules and IPv6 guard
        if st == 'ready' and clamav.available():
            self.update_defs(auto=True)
        elif not clamav.available():
            self.defs_label.setText('Virus definitions: ClamAV is not installed yet (install it above).')
        if st == 'ended':
            self.say('The admin service stopped.')

    def ensure_background(self):
        if not self.s.get('autostart_set'):
            try:
                autostart.set_enabled(True)
            except Exception:
                pass
            self.s['autostart_set'] = True; S.save(self.s)
        if self.s.get('background', True) and not watcher.running():
            host.spawn_self(['--watch'])
            QTimer.singleShot(3000, self.refresh_status)

    def update_defs(self, auto=False):
        if not self.need_admin() if not auto else not root.ready():
            return
        if 'defs' in self.busy:
            return
        self.busy.add('defs'); self.defs_label.setText('Virus definitions: checking for updates...')
        self.scan_log.clear()
        def done(res):
            self.busy.discard('defs')
            if isinstance(res, Exception):
                self.defs_label.setText('Virus definitions: could not update (%s). The current definitions still work.' % res); return
            self.defs = res
            col = self.c['accent'] if res['ok'] else self.c['warn']
            t = '<b style="color:%s">%s %s</b>' % (col, '\u2714' if res['ok'] else '\u26a0', res['headline'])
            if res.get('engine_note'):
                t += '<br><span style="color:%s">%s</span>' % (self.c['dim'], res['engine_note'])
            self.defs_label.setText(t); self.scan_defs.setText(t)
            self.update_explain()
            self.log_event('definitions: ' + res['headline'])
        self.bg(lambda: clamav.update(on_line=self.liner(self.scan_log)), done)

    # ---------- About ----------
    def build_about(self):
        w = QWidget(); v = QVBoxLayout(w)
        icon = asset('icon.png')
        if icon:
            logo = QLabel(); logo.setPixmap(QPixmap(icon).scaled(128, 128, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation))
            logo.setAlignment(Qt.AlignmentFlag.AlignCenter); v.addWidget(logo)
        v.setContentsMargins(16, 16, 16, 16); v.setSpacing(12)
        t = QLabel(APP_NAME); t.setObjectName('aboutTitle'); t.setAlignment(Qt.AlignmentFlag.AlignCenter); v.addWidget(t)
        ver = QLabel(f'Version {VERSION}' + (f' ({BUILD_LABEL})' if BUILD_LABEL else '')); ver.setObjectName('aboutVersion'); ver.setAlignment(Qt.AlignmentFlag.AlignCenter); v.addWidget(ver)
        don = QLabel('<h3>\u2764 Help me keep this free \u2014 Sponsor Now</h3>'
                     '<p>CyberShield is free and open source, built by one disabled Navy veteran with no company behind it. '
                     'Every security test, bug fix and new feature costs real money in AI tools and test hardware. '
                     'If it keeps your computer safe, please chip in. Even $3 keeps the next version coming.</p>')
        don.setObjectName('donateCard')
        don.setWordWrap(True); don.setTextFormat(Qt.TextFormat.RichText); don.setAlignment(Qt.AlignmentFlag.AlignCenter)
        v.addWidget(don)
        give = QPushButton('\u2764  Help me keep this free - Sponsor Now'); give.setObjectName('donateBtn'); give.setMinimumHeight(44)
        give.clicked.connect(lambda: open_url(DONATE_URL)); v.addWidget(give)
        intro = QLabel(self.ABOUT_INTRO)
        intro.setWordWrap(True); intro.setAlignment(Qt.AlignmentFlag.AlignCenter); v.addWidget(intro)
        lic = QLabel('License: GPL-3.0-or-later'); lic.setAlignment(Qt.AlignmentFlag.AlignCenter); v.addWidget(lic)
        for text, u in (('Veteran Prepper website', SITE_URL), ('Source code', SOURCE_URL), ('Report a bug', BUG_URL)):
            v.addWidget(button(text, lambda _=False, u=u: open_url(u)))
        v.addStretch(1)
        sc = QScrollArea(); sc.setWidgetResizable(True); sc.setWidget(w); self.add_tab(sc, 'About')

    # ---------- Status ----------
    def build_status(self):
        w = QWidget(); v = QVBoxLayout(w)
        self.st_head = label('<div style="font-size:16pt"><b>Checking your protection...</b></div>', rich=True); v.addWidget(self.st_head)
        self.adm_label = label('Admin service: starting'); v.addWidget(self.adm_label)
        self.defs_label = label('Virus definitions: waiting...', rich=True); v.addWidget(self.defs_label)
        g = QGroupBox('Setup check'); gv = QVBoxLayout(g)
        self.comp_table = table(['Component', 'State', 'What it is for']); gv.addWidget(sec('status.components', self.comp_table, 230, 'Components'))
        self.inst_all = button('Install everything missing', lambda: self.install(None))
        gv.addLayout(hrow(self.inst_all, button('Install selected', self.install_selected), button('Check again', self.refresh_status)))
        self.inst_log = QPlainTextEdit(); self.inst_log.setReadOnly(True); self.inst_log.setPlaceholderText('Install progress shows here.')
        gv.addWidget(sec('status.installlog', self.inst_log, 110, 'Install log')); v.addWidget(g)
        self.st_table = table(['Protection', 'State', 'What it means']); v.addWidget(sec('status.protection', self.st_table, 300, 'Protection list'))
        self.log_btn = button('Allow full security-log reading', self.allow_journal)
        v.addLayout(hrow(button('Quick scan Downloads', lambda: (self.tabs.setCurrentWidget(self.scan_tab), self.start_scan([downloads_dir()]))),
                         button('Scan my home folder', lambda: (self.tabs.setCurrentWidget(self.scan_tab), self.start_scan([os.path.expanduser('~')]))),
                         button('Disconnect VPN', self.vpn_off_all), self.log_btn))
        sc = QScrollArea(); sc.setWidgetResizable(True); sc.setWidget(w); self.add_tab(sc, 'Status')

    def gather_status(self):
        host.forget()
        if not host.platform_ok():
            return {'unsupported': True}
        d = {'comps': components.check()}
        d['clam'] = clamav.version()
        d['fw'] = firewall.backend(); d['fw_on'] = firewall.is_on() if d['fw'] else None
        d['rk'] = rootkit.tools()
        d['f2b'] = bool(host.which('fail2ban-client'))
        d['f2b_on'] = host.run(['systemctl', 'is-active', 'fail2ban'], timeout=15).out.strip() == 'active' if d['f2b'] else False
        d['nm'] = vpn.nmcli_ok()
        d['vpn'] = [c for c in vpn.connections() if c['active']] if d['nm'] else []
        d['q'] = len(quarantine.items())
        d['bg'] = watcher.running()
        try:
            d['vpn_fixed'] = vpn.repair_all() if d['nm'] and not d['vpn'] else {}
        except Exception:
            d['vpn_fixed'] = {}
        d['journal'] = intrusion.can_read_full_journal()
        try:
            d['lg'] = linkguard.is_on()
        except Exception:
            d['lg'] = False
        return d

    def refresh_status(self):
        if 'status' in self.busy:
            return
        self.busy.add('status'); self.say('Checking your protection...')
        def done(d):
            self.busy.discard('status'); self.show_status(d)
        self.bg(self.gather_status, done)

    def show_status(self, d):
        if isinstance(d, Exception):
            self.st_head.setText('<b>Could not check: %s</b>' % d); return
        self.status = d
        if d.get('vpn_fixed'):
            self.log_event('repaired VPN profile settings: %s' % d['vpn_fixed'])
        if d.get('unsupported'):
            self.st_head.setText('<div style="font-size:16pt"><b>This copy of CyberShield is for GNU/Linux. Download the Windows version for this computer.</b></div>'); return
        self.comp_rows = d['comps']
        fill(self.comp_table, [(r['name'], '\u2714 installed' if r['installed'] else (('\u2022 ' + r['skip']) if r.get('skip') else '\u26a0 missing (install it from your system)' if r.get('no_install') else '\u26a0 missing: one click to install'), r['why'])
                               for r in d['comps']], [self.c['accent'] if r['installed'] else (None if r.get('skip') else self.c['warn']) for r in d['comps']])
        miss = components.missing(d['comps'])
        self.inst_all.setEnabled(bool(miss)); self.inst_all.setText('Install everything missing (%d)' % len(miss) if miss else 'Everything is installed')
        rows = []; good = 0; total = 0
        def add(name, ok, state, means):
            nonlocal good, total
            if ok is not None:
                total += 1; good += 1 if ok else 0
            rows.append((name, ('\u2714 ' if ok else '\u26a0 ' if ok is False else '\u2022 ') + state, means))
        if d['clam']:
            add('Malware Detection', True, '%s' % d['clam'][0], (self.defs['headline'] if self.defs else 'Definitions dated %s.' % (d['clam'][2] or 'unknown')))
        else:
            add('Malware Detection', False, 'ClamAV not installed', 'Install it with one click above.')
        if d['fw']:
            st = {True: 'on', False: 'OFF', None: 'unknown'}[d['fw_on']]
            add('Firewall', d['fw_on'] if d['fw_on'] is not None else None, '%s is %s' % (d['fw'], st), 'See and change the rules on the Firewall tab.' if d['fw_on'] else 'Turn it on from the Firewall tab.')
        else:
            add('Firewall', False, 'no firewall program', 'Install ufw with one click above.')
        add('Automatic blocking', d['f2b_on'] if d['f2b'] else False, 'fail2ban running' if d['f2b_on'] else ('fail2ban installed but stopped' if d['f2b'] else 'fail2ban not installed'),
            'Repeat attackers are blocked automatically.' if d['f2b_on'] else 'Install or turn on fail2ban (Intrusion tab).')
        add('Background protection', d['bg'], 'running' if d['bg'] else 'not running', 'Intrusion alerts, Downloads and USB scanning, scheduled scans. Starts at login.' if d['bg'] else 'Turn it on in Settings.')
        add('Security log access', d['journal'] or root.ready(), 'full' if d['journal'] else ('full while this window is open' if root.ready() else 'partial'),
            'The background watcher can see every login attempt.' if d['journal'] else 'Press "Allow full security-log reading" below so the background watcher sees all login attempts (takes effect after your next login).')
        add('Rootkit checker', bool(d['rk']), ', '.join(d['rk']) or 'none installed', 'Run a check on the Rootkit tab.' if d['rk'] else 'Install rkhunter with one click above.')
        add('Link Guard', None, 'on' if d['lg'] else 'off', 'Links opened from other apps are checked first (Real-time tab).')
        if d['nm']:
            add('VPN', None, 'connected: ' + ', '.join(c['name'] for c in d['vpn']) if d['vpn'] else 'not connected', 'Proton VPN free on the VPN tab.')
        add('Quarantine', None, '%d item(s)' % d['q'], 'Restore or delete on the Quarantine tab.')
        fill(self.st_table, rows)
        self.log_btn.setVisible(not d['journal'])
        col = self.c['accent'] if good == total else self.c['warn']
        self.st_head.setText('<div style="font-size:16pt; color:%s"><b>%s</b></div>' % (col, 'You are protected' if good == total else '%d of %d protections are on' % (good, total)))
        self.say('Protection check done.')
        self.scan_tool.setText(('Scanner: %s' % d['clam'][0]) if d['clam'] else 'ClamAV is not installed yet: install it on the Status tab with one click.')
        self.rk_tools.setText('Installed: ' + (', '.join(d['rk']) if d['rk'] else 'none yet. Install rkhunter on the Status tab with one click.'))
        cur = self.rk_tool.currentText(); self.rk_tool.clear(); self.rk_tool.addItems(d['rk'])
        if cur in d['rk']:
            self.rk_tool.setCurrentText(cur)
        self.rk_run.setEnabled(bool(d['rk']))
        self.fw_backend.setText('Firewall program: %s' % (d['fw'] or 'none found (install ufw on the Status tab)'))
        self.lg_on.blockSignals(True); self.lg_on.setChecked(bool(d['lg'])); self.lg_on.blockSignals(False)
        self.bg_state.setText('Background protection: ' + ('\u2714 running (tray icon)' if d['bg'] else 'not running'))
        self.refresh_vpn()

    def install_selected(self):
        rows = sorted({i.row() for i in self.comp_table.selectedItems()})
        keys = [self.comp_rows[r]['key'] for r in rows if r < len(self.comp_rows) and not self.comp_rows[r]['installed'] and not self.comp_rows[r].get('no_install')]
        if keys:
            self.install(keys)
        else:
            self.say('Select a missing component first.')

    def install(self, keys=None, then=None):
        keys = keys or components.missing(self.comp_rows)
        if not keys or not self.need_admin():
            return
        if 'install' in self.busy:
            self.say('An install is already running.'); return
        names = ', '.join(r['name'] for r in self.comp_rows if r['key'] in keys) or ', '.join(keys)
        if not self.shot and QMessageBox.question(self, 'Install', 'Install %s now? This downloads them from your system\'s normal software sources. '
                                                  'Nothing will be removed: the install stops if anything would be.' % names) != QMessageBox.StandardButton.Yes:
            return
        self.busy.add('install'); self.inst_log.clear(); self.inst_all.setEnabled(False); self.say('Installing %s...' % names)
        def done(res):
            self.busy.discard('install'); host.forget()
            if isinstance(res, Exception):
                self.inst_log.appendPlainText('Stopped: %s' % res); self.err('Install', res)
            else:
                for n in res.get('notes', []):
                    self.inst_log.appendPlainText('\u2714 ' + n)
                self.say('Installed: %s' % names)
                if 'clamav' in keys:
                    self.update_defs(auto=True)
            self.refresh_status()
            if then:
                then()
        self.bg(lambda: root.call('install', {'components': keys}, on_line=self.liner(self.inst_log)), done)

    def allow_journal(self):
        if not self.need_admin():
            return
        def done(res):
            if isinstance(res, Exception):
                self.err('Log access', res); return
            QMessageBox.information(self, 'Log access', 'Done. Your account (%s) can read the full security log after you log out and back in. '
                                    'Until then, CyberShield reads it through its admin service while this window is open.' % res.get('user'))
        self.bg(lambda: root.call('journal_access'), done)

    # ---------- Malware Detection ----------
    def build_scan(self):
        w = QWidget(); v = QVBoxLayout(w);         self.explain = box(''); v.addWidget(self.explain); self.update_explain()
        self.scan_tool = label('Looking for ClamAV...'); v.addWidget(self.scan_tool)
        self.scan_defs = label('', rich=True); v.addWidget(self.scan_defs)
        v.addLayout(hrow(button('Quick scan (Downloads)', lambda: self.start_scan([downloads_dir()])), button('Home folder', lambda: self.start_scan([os.path.expanduser('~')])),
                         button('Full computer', lambda: self.start_scan(['/'], full=True)), button('Choose folder...', self.scan_custom),
                         button('Choose file...', self.scan_file), button('USB drive...', self.scan_usb)))
        self.scan_stop = button('Stop scan', lambda: self.scan_job and self.scan_job.stop()); self.scan_stop.setEnabled(False)
        v.addLayout(hrow(self.scan_stop, button('Update definitions now', lambda: self.update_defs())))
        self.scan_prog = QProgressBar(); self.scan_prog.setRange(0, 1); self.scan_prog.setValue(0); v.addWidget(self.scan_prog)
        self.scan_state = label(''); v.addWidget(self.scan_state)
        self.scan_found = table(['File', 'Threat', 'Action']); v.addWidget(sec('scan.found', self.scan_found, 200, 'Threats found'))
        v.addLayout(hrow(button('Quarantine selected', self.quarantine_selected), button('Quarantine all', lambda: self.quarantine_selected(all_rows=True))))
        self.scan_log = QPlainTextEdit(); self.scan_log.setReadOnly(True); self.scan_log.setMaximumBlockCount(4000); v.addWidget(sec('scan.log', self.scan_log, 200, 'Scan log'))
        self.scan_tab = self.add_tab(w, 'Malware Detection')

    def update_explain(self):
        sigs = (self.defs or {}).get('sigs') or 0
        n = ('about %.1f million' % (sigs / 1e6)) if sigs > 100000 else 'millions of'
        self.explain.setText(
            '<b>What Malware Detection catches:</b> CyberShield uses ClamAV with %s known-threat signatures, updated every time CyberShield opens: '
            'viruses, trojans, ransomware, booby-trapped Office documents and PDFs, phishing pages and emails saved to disk, malicious scripts '
            '(JavaScript, macros, PowerShell, shell) and Windows malware hiding in downloads or on USB drives. Anything found can go to quarantine, '
            'and the Downloads watch checks new downloads on its own.<br><b>What it does not do:</b> it only knows threats already in its database, so brand-new '
            'malware can slip by; it does not watch how programs behave while they run or scan memory. Rootkits hiding inside the system are the Rootkit tab\'s job (rkhunter).' % n)

    def scan_custom(self):
        d = self.pick_dir('Choose a folder to scan')
        if d:
            self.start_scan([d])

    def scan_file(self):
        f = self.pick_file('Choose a file to scan')
        if f:
            self.start_scan([f])

    def scan_usb(self):
        roots = []
        user = os.environ.get('USER') or os.path.basename(os.path.expanduser('~'))
        for r in ('/media/' + user, '/run/media/' + user):
            if os.path.isdir(r):
                roots += [os.path.join(r, n) for n in os.listdir(r)]
        if not roots:
            self.say('No USB drive is plugged in (nothing under /media).'); return
        start = os.path.dirname(roots[0])
        d = QFileDialog.getExistingDirectory(self, 'Choose the USB drive', start, QFileDialog.Option.DontUseNativeDialog | QFileDialog.Option.ShowDirsOnly)
        if d:
            self.start_scan([d], kind='usb')

    def start_scan(self, paths, full=False, kind='manual'):
        if self.scan_job and self.scan_job.running():
            self.say('A scan is already running.'); return
        if not clamav.available():
            self.scan_state.setText('ClamAV is not installed yet: install it on the Status tab with one click.'); return
        self.scan_found.setRowCount(0); self.scan_log.clear(); self.scan_t0 = time.time(); self.scan_paths = paths; self.scan_kind = kind
        self.scan_prog.setRange(0, 0); self.scan_stop.setEnabled(True)
        self.scan_state.setText('Scanning %s ... (big folders take a while; ClamAV loads its signatures first)' % ', '.join(paths))
        self.scan_job = Job(self, clamav.scan_args(paths, full), self.scan_line, self.scan_done)

    def scan_line(self, line):
        hit = clamav.parse_line(line, self.scan_paths)
        if hit:
            i = self.scan_found.rowCount(); self.scan_found.insertRow(i)
            for j, v in enumerate((hit[0], hit[1], 'found')):
                self.scan_found.setItem(i, j, QTableWidgetItem(v))
            self.scan_found.resizeColumnsToContents()
        if line.strip():
            self.scan_log.appendPlainText(line)

    def scan_done(self, code, out):
        self.scan_prog.setRange(0, 1); self.scan_prog.setValue(1); self.scan_stop.setEnabled(False)
        summ = clamav.parse_summary(out); n = self.scan_found.rowCount(); secs = int(time.time() - self.scan_t0)
        if code == 0:
            msg = '\u2714 Clean. No threats found. %s files checked in %ds.' % (summ.get('Scanned files', '?'), secs)
        elif code == 1:
            msg = '\u26a0 %d threat(s) found in %s files. Quarantine them below.' % (n, summ.get('Scanned files', '?'))
        else:
            msg = 'The scan stopped early (code %s). %s' % (code, 'Some files could not be read; see the log below.' if n == 0 else '%d threat(s) found before it stopped.' % n)
        self.scan_state.setText(msg); self.say(msg)
        hits = [(self.scan_found.item(r, 0).text(), self.scan_found.item(r, 1).text()) for r in range(n)]
        try:
            reports.save(self.scan_kind, ', '.join(self.scan_paths), code, hits, summ, 0, self.scan_t0); self.refresh_reports()
        except Exception:
            pass
        self.log_event('scan %s -> code %s, %d found, %s files' % (self.scan_paths, code, n, summ.get('Scanned files', '?')))

    def quarantine_selected(self, all_rows=False):
        rows = range(self.scan_found.rowCount()) if all_rows else sorted({i.row() for i in self.scan_found.selectedItems()})
        todo = [(r, self.scan_found.item(r, 0).text(), self.scan_found.item(r, 1).text()) for r in rows if self.scan_found.item(r, 2).text() == 'found']
        if not todo:
            return
        def work():
            res = []
            for r, path, sig in todo:
                try:
                    quarantine.add(path, sig); res.append((r, 'quarantined'))
                except Exception as e:
                    res.append((r, 'failed: %s' % e))
            return res
        def done(res):
            if isinstance(res, Exception):
                self.err('Quarantine', res); return
            for r, st in res:
                self.scan_found.item(r, 2).setText(st)
            self.say('%d file(s) moved to quarantine.' % sum(1 for _, s in res if s == 'quarantined')); self.refresh_quarantine()
        self.bg(work, done)

    # ---------- Quarantine ----------
    def build_quarantine(self):
        w = QWidget(); v = QVBoxLayout(w)
        v.addWidget(label('Files moved here can\'t run. Restore one if you are sure it is safe, or delete it for good. Stored in: ' + quarantine.qdir()))
        self.q_table = table(['When', 'Threat', 'Was at', 'Size', 'ID']); v.addWidget(sec('quarantine.list', self.q_table, 380, 'Quarantine list'))
        v.addLayout(hrow(button('Restore selected', self.q_restore), button('Delete selected for good', self.q_delete), button('Refresh', self.refresh_quarantine)))
        self.add_tab(w, 'Quarantine')

    def refresh_quarantine(self):
        fill(self.q_table, [(r['quarantined'], r['signature'], r['original'], r['size'], r['id']) for r in quarantine.items()])

    def q_selected(self):
        return [self.q_table.item(i, 4).text() for i in sorted({x.row() for x in self.q_table.selectedItems()})]

    def q_restore(self):
        ids = self.q_selected()
        if not ids or QMessageBox.question(self, 'Restore', 'Put %d file(s) back where they were? Only do this if you are sure they are safe.' % len(ids)) != QMessageBox.StandardButton.Yes:
            return
        for q in ids:
            try:
                quarantine.restore(q)
            except FileExistsError as e:
                self.err('Restore', 'A file already exists at %s. Move it first.' % e)
            except Exception as e:
                self.err('Restore', e)
        self.refresh_quarantine(); self.say('Restored.')

    def q_delete(self):
        ids = self.q_selected()
        if not ids or QMessageBox.question(self, 'Delete', 'Delete %d quarantined file(s) for good?' % len(ids)) != QMessageBox.StandardButton.Yes:
            return
        for q in ids:
            try:
                quarantine.delete(q)
            except Exception as e:
                self.err('Delete', e)
        self.refresh_quarantine(); self.say('Deleted.')

    # ---------- Reports + schedule ----------
    def build_reports(self):
        w = QWidget(); v = QVBoxLayout(w)
        g = QGroupBox('Scheduled scans (run by the background protection)'); f = QHBoxLayout(g)
        sch = self.s.get('schedule') or {'freq': 'weekly', 'day': 6, 'time': '12:00', 'target': 'home'}
        self.sch_freq = QComboBox(); self.sch_freq.addItems(['off', 'daily', 'weekly']); self.sch_freq.setCurrentText(sch.get('freq', 'weekly'))
        self.sch_day = QComboBox(); self.sch_day.addItems(['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday']); self.sch_day.setCurrentIndex(int(sch.get('day', 6)))
        self.sch_time = QTimeEdit(QTime.fromString(sch.get('time', '12:00'), 'HH:mm')); self.sch_time.setDisplayFormat('h:mm AP')
        self.sch_target = QComboBox(); self.sch_target.addItems(['home folder', 'full computer']); self.sch_target.setCurrentIndex(1 if sch.get('target') == 'full' else 0)
        for x in (label('How often'), self.sch_freq, label('Day'), self.sch_day, label('Time'), self.sch_time, label('What'), self.sch_target, button('Save schedule', self.save_schedule)):
            f.addWidget(x)
        v.addWidget(g)
        self.sch_next = label(''); v.addWidget(self.sch_next); self.show_next()
        self.rep_table = table(['Finished', 'Type', 'What', 'Result', 'Files', 'Threats']); self.rep_table.itemSelectionChanged.connect(self.show_report)
        self.rep_text = QPlainTextEdit(); self.rep_text.setReadOnly(True)
        v.addWidget(sec('reports.list', self.rep_table, 240, 'Report list')); v.addWidget(sec('reports.detail', self.rep_text, 200, 'Report details'))
        v.addLayout(hrow(button('Refresh', self.refresh_reports), button('Open reports folder', lambda: open_url(QUrl.fromLocalFile(reports.rdir()).toString()))))
        self.add_tab(w, 'Reports')

    def save_schedule(self):
        self.s = S.load()
        self.s['schedule'] = {'freq': self.sch_freq.currentText(), 'day': self.sch_day.currentIndex(), 'time': self.sch_time.time().toString('HH:mm'),
                              'target': 'full' if self.sch_target.currentIndex() == 1 else 'home'}
        S.save(self.s); self.show_next(); self.say('Schedule saved.')

    def show_next(self):
        t = watcher.next_due(self.s.get('schedule') or {'freq': 'weekly', 'day': 6, 'time': '12:00'})
        self.sch_next.setText('Next scheduled scan: %s' % (time.strftime('%A %b %d, %I:%M %p', time.localtime(t)) if t else 'none (schedule is off)'))
        if not self.s.get('schedule'):
            self.s['schedule'] = {'freq': 'weekly', 'day': 6, 'time': '12:00', 'target': 'home'}; S.save(self.s)

    def refresh_reports(self):
        self.reps = reports.all_reports()
        fill(self.rep_table, [(r['finished'], r['kind'], r['target'], r['verdict'], r['summary'].get('Scanned files', '?'), len(r['found'])) for r in self.reps],
             [self.c['bad'] if r['found'] else self.c['accent'] for r in self.reps])

    def show_report(self):
        rows = sorted({i.row() for i in self.rep_table.selectedItems()})
        if rows and rows[0] < len(self.reps):
            self.rep_text.setPlainText(reports.text(self.reps[rows[0]]))

    # ---------- Firewall ----------
    def build_firewall(self):
        w = QWidget(); v = QVBoxLayout(w)
        self.fw_backend = label('Firewall program: checking...'); v.addWidget(self.fw_backend)
        v.addLayout(hrow(button('Show my rules', self.fw_load), button('Turn firewall on', lambda: self.fw_change('enable')), button('Turn firewall off', lambda: self.fw_change('disable'))))
        self.fw_state = label('', rich=True); v.addWidget(self.fw_state)
        self.fw_table = table(['#', 'In plain language', 'Exact rule']); v.addWidget(sec('firewall.rules', self.fw_table, 260, 'Firewall rules'))
        v.addLayout(hrow(button('Delete selected rule', self.fw_delete)))
        g = QGroupBox('Add a rule'); f = QHBoxLayout(g)
        self.fw_port = QLineEdit(); self.fw_port.setPlaceholderText('port, e.g. 22 or 8096'); f.addWidget(self.fw_port)
        self.fw_proto = QComboBox(); self.fw_proto.addItems(['tcp', 'udp', 'any']); f.addWidget(self.fw_proto)
        f.addWidget(button('Allow incoming', lambda: self.fw_change('allow_port', self.fw_port.text(), self.fw_proto.currentText())))
        f.addWidget(button('Block incoming', lambda: self.fw_change('block_port', self.fw_port.text(), self.fw_proto.currentText())))
        self.fw_ip = QLineEdit(); self.fw_ip.setPlaceholderText('address, e.g. 203.0.113.5'); f.addWidget(self.fw_ip)
        f.addWidget(button('Block this address', lambda: self.fw_change('block_ip', self.fw_ip.text())))
        v.addWidget(g)
        g = QGroupBox('Advanced: raw nftables rules'); gv = QVBoxLayout(g)
        gv.addWidget(label('Write your own nftables rules. CyberShield keeps them in their own table (inet cybershield) so ufw and fail2ban keep working. '
                           'Rules are checked by nftables before anything changes.'))
        self.nft_edit = QPlainTextEdit(); self.nft_edit.setPlainText(NFT_TEMPLATE)
        self.nft_edit.setStyleSheet('QPlainTextEdit { font-family: monospace; }'); gv.addWidget(sec('firewall.nft', self.nft_edit, 200, 'nftables editor'))
        self.nft_persist = QCheckBox('Keep these rules after a restart')
        gv.addLayout(hrow(button('Load my table', self.nft_load), button('Check and apply', self.nft_apply), self.nft_persist,
                          button('Remove my table', self.nft_remove), button('Show full ruleset', self.nft_full)))
        v.addWidget(g)
        sc = QScrollArea(); sc.setWidgetResizable(True); sc.setWidget(w); self.add_tab(sc, 'Firewall')

    def fw_load(self):
        if firewall.backend() != 'firewalld' and not self.need_admin():
            return
        self.say('Reading firewall rules...')
        self.bg(firewall.read_rules, self.fw_show)

    def fw_show(self, d):
        if isinstance(d, Exception):
            self.err('Firewall', d); return
        self.fw_state.setText('<b>Status: %s.</b> %s' % (d['status'], d['defaults_plain']))
        fill(self.fw_table, [(r['num'] if r['num'] is not None else '', r['plain'], r['raw']) for r in d['rules']] or [('', 'No rules yet: only the defaults above apply.', '')])
        self.say('Firewall rules loaded.')

    def fw_change(self, kind, value='', proto='any', num=None):
        if not self.need_admin():
            return
        def done(res):
            if isinstance(res, Exception):
                self.err('Firewall', res); return
            self.say('Firewall updated: ' + (res.splitlines()[-1] if res else kind)); self.fw_load(); QTimer.singleShot(800, self.refresh_status)
        self.say('Changing the firewall...'); self.bg(lambda: firewall.change(kind, value, proto, num), done)

    def fw_delete(self):
        rows = sorted({i.row() for i in self.fw_table.selectedItems()})
        if not rows or not self.fw_table.item(rows[0], 0).text().strip():
            self.say('Select a numbered rule first.'); return
        n = int(self.fw_table.item(rows[0], 0).text())
        if QMessageBox.question(self, 'Delete rule', 'Delete rule %d: %s?' % (n, self.fw_table.item(rows[0], 1).text())) == QMessageBox.StandardButton.Yes:
            self.fw_change('delete', num=n)

    def nft_load(self):
        if not self.need_admin():
            return
        def done(res):
            if isinstance(res, Exception):
                self.err('nftables', res); return
            txt = res.get('saved') or res.get('live')
            self.nft_edit.setPlainText(txt or NFT_TEMPLATE); self.nft_persist.setChecked(bool(res.get('persist')))
            self.say('Loaded your nftables table.' if txt else 'You have no table yet; the example is shown.')
        self.bg(lambda: root.call('nft_table_get'), done)

    def nft_apply(self):
        if not self.need_admin():
            return
        text, persist = self.nft_edit.toPlainText(), self.nft_persist.isChecked()
        def done(res):
            if isinstance(res, Exception):
                self.err('nftables', res); return
            self.say('Your nftables rules are active%s.' % (' and will survive a restart' if persist else ' until the next restart'))
        self.bg(lambda: root.call('nft_table_apply', {'text': text, 'persist': persist}), done)

    def nft_remove(self):
        if not self.need_admin() or QMessageBox.question(self, 'nftables', 'Remove your CyberShield nftables table?') != QMessageBox.StandardButton.Yes:
            return
        self.bg(lambda: root.call('nft_table_remove'), lambda res: self.err('nftables', res) if isinstance(res, Exception) else self.say('Your nftables table was removed.'))

    def nft_full(self):
        if not self.need_admin():
            return
        def done(res):
            if isinstance(res, Exception):
                self.err('nftables', res); return
            dlg = QPlainTextEdit(); dlg.setReadOnly(True); dlg.setPlainText(res.get('text', '')); dlg.setWindowTitle('Full nftables ruleset (read only)')
            dlg.resize(900, 600); dlg.setStyleSheet('QPlainTextEdit { font-family: monospace; }'); dlg.show(); self._nftview = dlg
        self.bg(lambda: root.call('nft_ruleset'), done)

    # ---------- Intrusion ----------
    def build_intrusion(self):
        w = QWidget(); v = QVBoxLayout(w)
        v.addWidget(label('Who has been trying to get in? The background protection watches the security log all the time and alerts you the moment someone '
                          'fails to log in or logs in over SSH. fail2ban blocks repeat attackers automatically. Below: the last 24 hours and the open doors on this computer.'))
        self.bg_state = label('Background protection: checking...'); v.addWidget(self.bg_state)
        v.addLayout(hrow(button('Check failed logins', self.ids_load), button('Block selected address', self.ids_block), button('Show fail2ban bans', self.f2b_load),
                         button('Turn on automatic blocking', self.f2b_setup)))
        self.ids_state = label(''); v.addWidget(self.ids_state)
        self.ids_table = table(['Address', 'Tries', 'Usernames tried', 'First', 'Last', 'Verdict']); v.addWidget(sec('intrusion.logins', self.ids_table, 200, 'Failed logins'))
        v.addWidget(label('<b>Open doors (listening network ports)</b>', rich=True))
        self.ports_table = table(['Port', 'What it is', 'Reachable from']); v.addWidget(sec('intrusion.ports', self.ports_table, 240, 'Open ports'))
        self.f2b_text = QPlainTextEdit(); self.f2b_text.setReadOnly(True); self.f2b_text.setPlaceholderText('fail2ban status appears here.'); v.addWidget(sec('intrusion.f2b', self.f2b_text, 120, 'fail2ban status'))
        self.add_tab(w, 'Intrusion')

    def ids_load(self):
        self.say('Reading the security log...')
        self.bg(lambda: (intrusion.failed_logins(24), intrusion.listening()), self.ids_show)

    def ids_show(self, res):
        if isinstance(res, Exception):
            self.err('Intrusion check', res); return
        d, ports = res
        fill(self.ids_table, [(r['ip'], r['count'], r['users'], r['first'], r['last'], 'ATTACK: block it' if r['attack'] else 'watch') for r in d['remote']],
             [self.c['bad'] if r['attack'] else None for r in d['remote']])
        msg = '%d address(es) failed to log in over the last 24 hours; %d look like attacks (%d+ tries). %d wrong password(s) typed on this computer.' % (
            len(d['remote']), sum(1 for r in d['remote'] if r['attack']), intrusion.ATTACK_THRESHOLD, d['local_failures'])
        if not d['remote']:
            msg = '\u2714 No failed remote logins in the last 24 hours. %d wrong password(s) typed on this computer.' % d['local_failures']
        if d.get('limited'):
            msg += ' (Only part of the log was visible; it will be complete once the admin service is running.)'
        self.ids_state.setText(msg)
        fill(self.ports_table, [('%s/%s' % (p['port'], p['proto']), p['name'] or '-', 'other devices on the network' if p['exposed'] else 'this computer only') for p in ports])
        self.say('Intrusion check done.')

    def ids_block(self):
        rows = sorted({i.row() for i in self.ids_table.selectedItems()})
        if not rows:
            self.say('Select an address first.'); return
        ip = self.ids_table.item(rows[0], 0).text()
        if QMessageBox.question(self, 'Block', 'Block all connections from %s in the firewall?' % ip) == QMessageBox.StandardButton.Yes:
            self.fw_change('block_ip', ip)

    def f2b_load(self):
        if not self.need_admin():
            return
        def done(res):
            if isinstance(res, Exception):
                self.err('fail2ban', res); return
            self.f2b_text.setPlainText(res if res is not None else 'fail2ban is not installed yet. Press "Turn on automatic blocking".')
        self.bg(intrusion.fail2ban_status, done)

    def f2b_setup(self):
        if not self.need_admin():
            return
        if not host.which('fail2ban-client'):
            self.install(['fail2ban']); return
        def done(res):
            if isinstance(res, Exception):
                self.err('fail2ban', res); return
            self.f2b_text.setPlainText(res.get('note', '')); self.refresh_status()
        self.bg(lambda: root.call('setup', {'component': 'fail2ban'}), done)

    # ---------- Rootkit ----------
    def build_rootkit(self):
        w = QWidget(); v = QVBoxLayout(w)
        v.addWidget(label('A rootkit hides deep in the system to keep an attacker in control. CyberShield runs rkhunter or chkrootkit, checks every flagged file '
                          'against your package database, and gives each finding a risk level: Safe (known false positive), Low, Medium or High/Critical.'))
        self.rk_tools = label('Installed: checking...'); v.addWidget(self.rk_tools)
        self.rk_tool = QComboBox()
        self.rk_run = button('Run rootkit check', self.rk_start); self.rk_run.setEnabled(False)
        v.addLayout(hrow(self.rk_tool, self.rk_run, button('Accept system changes', self.rk_accept, 'After updates: tell rkhunter the current system files are the good ones.'),
                         button('Set up rkhunter safe list', lambda: self.rk_setup())))
        self.rk_prog = QProgressBar(); self.rk_prog.setRange(0, 1); v.addWidget(self.rk_prog)
        self.rk_state = label(''); v.addWidget(self.rk_state)
        self.rk_table = table(['Risk level', 'Finding', 'What it means', 'What to do']); v.addWidget(sec('rootkit.findings', self.rk_table, 320, 'Findings'))
        self.rk_log = QPlainTextEdit(); self.rk_log.setReadOnly(True); v.addWidget(sec('rootkit.log', self.rk_log, 140, 'Rootkit log'))
        self.add_tab(w, 'Rootkit')

    def rk_start(self):
        tool = self.rk_tool.currentText()
        if not tool or 'rk' in self.busy or not self.need_admin():
            return
        self.busy.add('rk'); self.rk_log.clear(); self.rk_table.setRowCount(0); self.rk_prog.setRange(0, 0); self.rk_state.setText('Running %s (a few minutes)...' % tool)
        def done(res):
            self.busy.discard('rk'); self.rk_prog.setRange(0, 1); self.rk_prog.setValue(1)
            if isinstance(res, Exception):
                self.rk_state.setText('The check did not finish: %s' % res); return
            self.rk_show(tool, res['rows'])
        self.bg(lambda: rootkit.check(tool, on_line=self.liner(self.rk_log)), done)

    def rk_show(self, tool, rows):
        fill(self.rk_table, [(r['level'], r['finding'], r['explain'], r['action']) for r in rows], [risk_colors(self.c)[r['level']] for r in rows])
        cnt = {lv: sum(1 for r in rows if r['level'] == lv) for lv in risk.ORDER}
        if not rows:
            self.rk_state.setText('\u2714 %s found nothing suspicious.' % tool)
        else:
            worst = rows[0]['level']
            self.rk_state.setText('%s %s: %d high, %d medium, %d low, %d safe (known false positives).' % ('\u26a0\u26a0' if worst == risk.HIGH else '\u26a0' if worst == risk.MEDIUM else '\u2714',
                                  tool, cnt[risk.HIGH], cnt[risk.MEDIUM], cnt[risk.LOW], cnt[risk.SAFE]))
        self.log_event('rootkit %s -> %s' % (tool, cnt))

    def rk_accept(self):
        if not self.need_admin():
            return
        self.rk_state.setText('Recording the current system files as good...')
        self.bg(lambda: rootkit.accept_changes(self.liner(self.rk_log)), lambda res: self.rk_state.setText('Could not: %s' % res if isinstance(res, Exception) else '\u2714 Done. Run the check again.'))

    def rk_setup(self):
        if not self.need_admin():
            return
        if not host.which('rkhunter'):
            self.install(['rkhunter']); return
        self.rk_state.setText('Setting up rkhunter...')
        self.bg(lambda: root.call('setup', {'component': 'rkhunter'}, on_line=self.liner(self.rk_log)),
                lambda res: self.rk_state.setText('Could not: %s' % res if isinstance(res, Exception) else '\u2714 ' + res.get('note', '')))

    # ---------- VPN ----------
    def build_vpn(self):
        w = QWidget(); v = QVBoxLayout(w)
        v.addWidget(box('<b>Proton VPN free</b> hides your traffic from your internet provider and public Wi-Fi. Free, no ads, no data limit.<br>'
                        '<b>Get a country:</b> press "Get another country". Proton\'s page opens: sign in (or make a free account), choose ' + ('Windows' if sys.platform == 'win32' else 'GNU/Linux') + ' and WireGuard, pick a country and download. '
                        'CyberShield spots each file in your Downloads, imports it and adds that country to the list below. Do it again for every country you want. '
                        '(Proton does not let other apps sign in for you, so this happens on Proton\'s own page.)<br>' +
                        ('<b>Location:</b> while connected, WireGuard\'s kill switch blocks IPv6 and DNS outside the tunnel so websites cannot see your real address. ' if sys.platform == 'win32' else
                         '<b>Location:</b> if the chosen server has no IPv6, CyberShield blocks IPv6 while connected so websites cannot see your real address that way. ') +
                        'A browser can still tell a site where you are if you <b>allow its location request</b> (that uses nearby Wi-Fi, not the VPN). '
                        'Answer "Block" / "Never allow", or turn location off for that site in the browser\'s site settings. '
                        '"VPN check-up" shows Your IPv4 / IPv6 location.'))
        self.vpn_combo = QComboBox(); self.vpn_combo.setMinimumWidth(380)
        self.vpn_combo.setToolTip('Choose the country / server to connect to')
        self.vpn_conn_btn = button('Connect', lambda: self.vpn_do('up'))
        self.vpn_off_btn = button('\u23fb  Disconnect VPN', self.vpn_off_all)
        self.vpn_off_btn.setStyleSheet('QPushButton { font-weight: bold; border: 2px solid #ffb000; }')
        v.addLayout(hrow(label('<b>Country / server:</b>', rich=True), self.vpn_combo, self.vpn_conn_btn, self.vpn_off_btn))
        v.addLayout(hrow(button('Get another country (opens Proton)', self.vpn_get_more), button('Import file(s)...', self.vpn_import),
                         button('Set country...', self.vpn_set_country), button('Remove', lambda: self.vpn_do('remove')), button('VPN check-up', self.vpn_checkup),
                         button('Refresh', self.refresh_vpn)))
        self.vpn_state = label('', rich=True); v.addWidget(self.vpn_state)
        self.vpn_table = table(['Country / server', 'Connection', 'State']); self.vpn_table.itemSelectionChanged.connect(self.vpn_table_pick)
        v.addWidget(sec('vpn.servers', self.vpn_table, 150, 'Servers'))
        g = QGroupBox('Skip the VPN (split tunneling): these keep using your normal connection'); gv = QVBoxLayout(g)
        sp = self.s.get('split') or {'apps': ['Grok Bot'], 'destinations': []}
        self.sp_grok = QCheckBox('Grok Bot (recommended: keeps your chat with your bots working)'); self.sp_grok.setChecked('Grok Bot' in sp.get('apps', []))
        gv.addWidget(self.sp_grok)
        self.sp_apps_lbl = label('Other apps (tick to skip the VPN):'); gv.addWidget(self.sp_apps_lbl)
        self.sp_apps = QListWidget(); gv.addWidget(sec('vpn.apps', self.sp_apps, 120, 'Apps that skip the VPN'))
        self.sp_dest = QLineEdit(', '.join(sp.get('destinations', []))); self.sp_dest.setPlaceholderText('websites or addresses, comma separated, e.g. mybank.com, 192.168.1.0/24')
        gv.addWidget(self.sp_dest)
        self.sp_ref_btn = button('Refresh app list', self.sp_refresh)
        gv.addLayout(hrow(self.sp_ref_btn, button('Save', self.sp_save), button('Apply now (while connected)', self.sp_apply_now)))
        v.addWidget(g)
        self.vpn_check = table(['Check', 'Result']); v.addWidget(sec('vpn.checkup', self.vpn_check, 200, 'VPN check-up'))
        self.add_tab(w, 'VPN')
        QTimer.singleShot(1200, self.sp_refresh)

    def split_conf(self):
        apps = (['Grok Bot'] if self.sp_grok.isChecked() else []) + [self.sp_apps.item(i).text() for i in range(self.sp_apps.count())
                                                                      if self.sp_apps.item(i).checkState() == Qt.CheckState.Checked]
        return {'apps': apps, 'destinations': [x.strip() for x in self.sp_dest.text().split(',') if x.strip()]}

    def sp_save(self):
        self.s = S.load(); self.s['split'] = self.split_conf(); S.save(self.s); self.say('Skip-the-VPN list saved.')

    def sp_refresh(self):
        saved = set((self.s.get('split') or {}).get('apps', []))
        def done(res):
            if isinstance(res, Exception):
                return
            self.sp_apps.clear()
            for nm in sorted(res, key=str.lower):
                if 'grok' in nm.lower():
                    continue
                it = QListWidgetItem(nm); it.setFlags(it.flags() | Qt.ItemFlag.ItemIsUserCheckable)
                it.setCheckState(Qt.CheckState.Checked if nm in saved else Qt.CheckState.Unchecked); self.sp_apps.addItem(it)
        self.bg(lambda: sorted(vpn.running_apps().keys()), done)

    def sp_apply_now(self):
        self.sp_save()
        act = [c for c in vpn.connections() if c['active']]
        if not act:
            self.say('Not connected; the list is used next time you connect.'); return
        if not self.need_admin():
            return
        conf = self.split_conf()
        self.bg(lambda: vpn.apply_split(act[0]['name'], conf), lambda res: self.err('VPN', res) if isinstance(res, Exception) else self.vpn_state.setText(res))

    def refresh_vpn(self):
        def work():
            return vpn.connections() if vpn.nmcli_ok() else None
        def done(res):
            if isinstance(res, Exception) or res is None:
                self.vpn_state.setText(('VPN control needs WireGuard for Windows. Press "Install everything missing" on the Status tab.' if sys.platform == 'win32' else 'VPN control needs NetworkManager (nmcli), which was not found.') if res is None else str(res)); return
            res = [c for c in res if c['type'] == 'wireguard'] or res
            res.sort(key=lambda c: (not c['active'], c['label'].lower()))
            keep = self.vpn_combo.currentData() or self.s.get('vpn_last')
            self.vpn_combo.blockSignals(True); self.vpn_combo.clear()
            for c in res:
                self.vpn_combo.addItem(c['label'] + ('   [CONNECTED]' if c['active'] else ''), c['name'])
            i = self.vpn_combo.findData(keep)
            self.vpn_combo.setCurrentIndex(i if i >= 0 else 0); self.vpn_combo.blockSignals(False)
            fill(self.vpn_table, [(c['label'], c['name'], 'CONNECTED' if c['active'] else 'off') for c in res], [self.c['accent'] if c['active'] else None for c in res])
            on = [c for c in res if c['active']]
            self.vpn_off_btn.setEnabled(bool(on)); self.vpn_conn_btn.setEnabled(bool(res) and not on)
            self.vpn_state.setText(('<b style="color:%s">\u2714 VPN connected: %s</b>' % (self.c['accent'], ', '.join(c['label'] for c in on))) if on else
                                   ('VPN is off. Pick a country above and press Connect.' if res else 'No VPN servers yet. Press "Get another country" to add one.'))
        self.bg(work, done)

    def vpn_table_pick(self):
        rows = sorted({i.row() for i in self.vpn_table.selectedItems()})
        if rows:
            i = self.vpn_combo.findData(self.vpn_table.item(rows[0], 1).text())
            if i >= 0:
                self.vpn_combo.setCurrentIndex(i)

    def vpn_get_more(self):
        open_url(PROTON_DOWNLOADS_URL)
        d = downloads_dir()
        if os.path.isdir(d):
            self.vpn_seen = set(os.listdir(d)); self.vpn_watch_until = time.time() + 1800
            if d not in self.dlw.directories():
                self.dlw.addPath(d)
        self.vpn_state.setText('Waiting for WireGuard files in %s (next 30 minutes). On Proton\'s page choose GNU/Linux, WireGuard and a country, then download. '
                               'Download as many countries as you like: each one is added here.' % d)

    def vpn_dl_changed(self, d):
        if time.time() > getattr(self, 'vpn_watch_until', 0):
            self.dlw.removePath(d); return
        QTimer.singleShot(1500, lambda: self.vpn_scan_downloads(d))

    def vpn_scan_downloads(self, d):
        try:
            names = set(os.listdir(d))
        except OSError:
            return
        new = sorted(names - getattr(self, 'vpn_seen', set()))
        self.vpn_seen = names
        for n in new:
            p = os.path.join(d, n)
            if n.endswith('.conf') and vpn.looks_like_wireguard(p):
                self.vpn_import_path(p)

    def vpn_import(self):
        fs = QFileDialog.getOpenFileNames(self, 'Choose Proton WireGuard file(s)', downloads_dir(), 'WireGuard (*.conf);;All files (*)', options=QFileDialog.Option.DontUseNativeDialog)[0]
        for f in fs:
            self.vpn_import_path(f)

    def vpn_import_path(self, f):
        def done(res):
            if isinstance(res, Exception):
                self.err('VPN import', res); return
            name, lab = res
            self.vpn_state.setText('\u2714 Added %s.' % lab); self.say('Added VPN server: %s' % lab)
            self.s = S.load(); self.s['vpn_last'] = name; S.save(self.s)
            self.refresh_vpn()
            if not vpn.country_for(name) and not self.shot:
                QTimer.singleShot(300, lambda: self.vpn_set_country(name))
        self.bg(lambda: vpn.import_conf(f), done)

    def vpn_set_country(self, name=None):
        name = name if isinstance(name, str) else self.vpn_combo.currentData()
        if not name:
            self.say('Pick a server first.'); return
        items = sorted('%s (%s)' % (n, c) for c, n in vpn.COUNTRIES.items() if c != 'UK')
        item, ok = QInputDialog.getItem(self, 'Country', 'Which country is this server in?', items, 0, False)
        if ok and item:
            cc = item.rsplit('(', 1)[1].rstrip(')')
            vpn.set_meta(name, country=cc); self.refresh_vpn()

    def vpn_do(self, what):
        name = self.vpn_combo.currentData()
        if not name:
            self.say('Pick a country / server first.'); return
        conf = self.split_conf(); self.sp_save()
        self.s = S.load(); self.s['vpn_last'] = name; S.save(self.s)
        if what == 'up':
            fn = lambda: vpn.up(name, conf)
        elif what == 'remove':
            if QMessageBox.question(self, 'VPN', 'Remove %s?' % self.vpn_combo.currentText()) != QMessageBox.StandardButton.Yes:
                return
            fn = lambda: vpn.remove(name)
        else:
            fn = lambda: vpn.down(name)
        def done(res):
            if isinstance(res, Exception):
                self.err('VPN', res)
            elif isinstance(res, list) and res:
                self.vpn_state.setText('\u2714 Connected. ' + ' '.join(res))
            self.refresh_vpn(); QTimer.singleShot(500, self.refresh_status)
        self.say('Connecting (checks that traffic really flows)...' if what == 'up' else 'Working...'); self.bg(fn, done)

    def vpn_off_all(self):
        self.bg(vpn.disconnect_all, lambda res: (self.say('VPN disconnected.' if res else 'No VPN was connected.'), self.refresh_vpn()))

    def vpn_checkup(self):
        self.say('Checking the VPN...')
        self.bg(vpn.checkup, lambda res: self.err('VPN', res) if isinstance(res, Exception) else (fill(self.vpn_check, res), self.say('VPN check-up done.')))

    # ---------- Real-time ----------
    def build_realtime(self):
        w = QWidget(); v = QVBoxLayout(w)
        g = QGroupBox('Downloads and USB drives (watched by the background protection)'); gv = QVBoxLayout(g)
        self.rt_on = QCheckBox('Scan every new file in my Downloads folder as soon as it finishes'); self.rt_on.setChecked(bool(self.s.get('watch_downloads', True)))
        self.rt_on.toggled.connect(lambda on: self.set_opt('watch_downloads', on)); gv.addWidget(self.rt_on)
        self.rt_usb = QCheckBox('Scan USB drives when they are plugged in'); self.rt_usb.setChecked(self.s.get('usb_scan', 'auto') != 'off')
        self.rt_usb.toggled.connect(lambda on: self.set_opt('usb_scan', 'auto' if on else 'off')); gv.addWidget(self.rt_usb)
        self.rt_auto = QCheckBox('Move threats to quarantine automatically'); self.rt_auto.setChecked(bool(self.s.get('auto_quarantine', True)))
        self.rt_auto.toggled.connect(lambda on: self.set_opt('auto_quarantine', on)); gv.addWidget(self.rt_auto)
        self.rt_log = QPlainTextEdit(); self.rt_log.setReadOnly(True); self.rt_log.setMaximumBlockCount(400); gv.addWidget(sec('realtime.log', self.rt_log, 220, 'Real-time log'))
        v.addWidget(g)
        g = QGroupBox('Link Guard'); gv = QVBoxLayout(g)
        gv.addWidget(label('When Link Guard is on, links you open from other apps (email, chat, documents, the terminal, Grok Bot) come to CyberShield first. '
                           'Safe links open in your normal browser right away; risky ones show a warning first. Links clicked inside the browser itself are not checked.'))
        self.lg_on = QCheckBox('Check links before they open'); self.lg_on.toggled.connect(self.lg_toggle); gv.addWidget(self.lg_on)
        row = QHBoxLayout(); self.lc_in = QLineEdit(); self.lc_in.setPlaceholderText('or paste a link to check it: https://...'); row.addWidget(self.lc_in)
        b = button('Check link', self.lc_check); self.lc_in.returnPressed.connect(self.lc_check); row.addWidget(b); gv.addLayout(row)
        self.lc_out = label('', rich=True); gv.addWidget(self.lc_out)
        v.addWidget(g)
        self.add_tab(w, 'Real-time')

    def set_opt(self, k, val):
        self.s = S.load(); self.s[k] = val; S.save(self.s)

    def refresh_rt_log(self):
        p = os.path.join(data_dir(), 'logs', 'realtime.log')
        if not os.path.exists(p):
            open(p, 'a').close()
        if p not in self.rtw.files():
            self.rtw.addPath(p)
        try:
            with open(p, errors='replace') as f:
                lines = f.readlines()[-300:]
            self.rt_log.setPlainText(''.join(lines)); self.rt_log.verticalScrollBar().setValue(self.rt_log.verticalScrollBar().maximum())
        except OSError:
            pass

    def lg_toggle(self, on):
        def done(res):
            if isinstance(res, Exception):
                self.err('Link Guard', res); self.lg_on.blockSignals(True); self.lg_on.setChecked(not on); self.lg_on.blockSignals(False); return
            self.say(('Link Guard on. Checked links open in %s.' % res) if on else 'Link Guard off. Links open straight in %s again.' % (res or 'your browser'))
        self.bg(linkguard.enable if on else linkguard.disable, done)

    def lc_check(self):
        u = self.lc_in.text().strip()
        if not u:
            return
        r = linkcheck.check(u)
        col = {'ok': self.c['accent'], 'caution': self.c['warn'], 'bad': self.c['bad']}[r['level']]
        head = {'ok': '\u2714 No warning signs', 'caution': '\u26a0 Be careful', 'bad': '\u26a0 Looks dangerous: don\'t open it'}[r['level']]
        self.lc_out.setText('<b style="color:%s">%s</b> (%s)<ul>%s</ul>' % (col, head, r['host'] or '?', ''.join('<li>%s</li>' % x for x in r['reasons'])))

    # ---------- Settings ----------
    def build_settings(self):
        w = QWidget(); f = QFormLayout(w)
        th = QComboBox(); self._theme_combo = th; th.addItems(['auto', 'light', 'dark', 'high'])
        cur_th = self.s.get('theme', 'auto')
        th.setCurrentText('auto' if cur_th not in ('light', 'dark', 'high') else cur_th)
        th.currentTextChanged.connect(lambda t: (self.set_opt('theme', t), self._apply_theme()))
        f.addRow('Theme (auto = follow system)', th)
        al = QCheckBox('Start background protection when I log in (tray icon, intrusion alerts, Downloads/USB watch, scheduled scans)')
        al.setChecked(autostart.enabled()); al.toggled.connect(lambda on: (autostart.set_enabled(on), self.set_opt('background', on)))
        f.addRow(al)
        f.addRow(hrow(button('Start background protection now', lambda: (host.spawn_self(['--watch']), QTimer.singleShot(2500, self.refresh_status)))))
        f.addRow('App folder', label(data_dir()))
        f.addRow('Running inside', label('Flatpak sandbox (tools run on the computer through flatpak-spawn)' if host.in_flatpak() else 'directly on the computer'))
        f.addRow(self.tm_settings_box())
        self.add_tab(w, 'Settings')


    # ---------- Threat Memory (engine 1.1.0; CyberShield Shared Threat Memory 1.4.0) ----------
    TM_INTRO = ('<b>Remember the attacker.</b> CyberShield\'s detectors (firewall_agent, ids_agent, malware_agent, web_guard_agent) save every '
                '<b>risk signal</b> they see, and promote multi-step attacks and repeat attackers to <b>confirmed patterns</b>. Before each allow, '
                'step-up warning or block they look back for earlier signals about the same address, domain, file hash or account. Every '
                'decision gets a plain-English <b>Decision Trace</b> below.<br><br>'
                'With <b>CyberShield Shared Threat Memory</b> off (the default) this memory stays on this computer and CyberShield makes no network '
                'calls. Turn it on in Settings to also use the free community feed: threats that several independent CyberShield machines on '
                'different networks reported, that passed the protected list and an AI review, and that are <b>digitally signed</b> so CyberShield can '
                'prove nobody tampered with them. No account or key needed.')

    def build_threatmem(self):
        w = QWidget(); v = QVBoxLayout(w)
        v.addWidget(box(self.TM_INTRO, self.c['accent_dk']))
        self.tm_status = label('', rich=True); v.addWidget(self.tm_status)
        self.tm_query = QLineEdit(); self.tm_query.setPlaceholderText('An internet address, domain or file hash (SHA-256)')
        v.addLayout(hrow(QLabel('Look up'), self.tm_query,
                         button('Check', self.tm_lookup, 'Check this computer\'s memory and, when it is on, the signed community feed (nothing is reported)'),
                         button('Refresh', self.tm_refresh), stretch=False))
        self.tm_feed_table = table(['Type', 'Verified threat', 'Confidence', 'Machines', 'Networks', 'Also listed by', 'Expires'])
        self.tm_feed_table.itemSelectionChanged.connect(self.tm_show_feed)
        v.addWidget(sec('threatmem.feed', self.tm_feed_table, 170, 'Verified community threats (signed)'))
        self.tm_table = table(['Time', 'Machine', 'Detector', 'What', 'Entity', 'Risk', 'Action'])
        self.tm_table.itemSelectionChanged.connect(self.tm_show)
        v.addWidget(sec('threatmem.traces', self.tm_table, 200, 'Decision traces'))
        self.tm_text = QPlainTextEdit(); self.tm_text.setReadOnly(True); self.tm_text.setPlaceholderText('Select a decision or a threat to read its trace.')
        v.addWidget(sec('threatmem.trace', self.tm_text, 200, 'Decision trace'))
        self.add_tab(w, 'Threat Memory')
        self.tm_rows = []; self.tm_feed_rows = []
        QTimer.singleShot(400, self.tm_refresh)

    def tm_status_text(self):
        st = threatfeed.client().status()
        if not st['enabled']:
            return ('<b style="color:%s">CyberShield Shared Threat Memory: off</b> (memory on this computer only; no network calls).' % self.c['dim'])
        sig = st.get('verified')
        sig_txt = 'signatures verified' if sig else 'last signature check FAILED, nothing from it was used' if sig is False else 'not synced yet'
        ok = st['ok'] is not False and sig is not False
        head = '<b style="color:%s">%s CyberShield Shared Threat Memory: on</b> (%s; %d verified threat(s); signing key %s)' % (
            self.c['accent'] if ok else self.c['warn'], '\u2714' if ok else '\u26a0', sig_txt, st['count'], st['fingerprint'][:16])
        bits = ['last sync %s' % (time.strftime('%Y-%m-%d %H:%M', time.localtime(st['last_sync'])) if st['last_sync'] else 'never'),
                'contributing anonymized signals: %s' % ('on' if st['contribute'] else 'off'), 'signals sent %d' % st['reports_sent'],
                'lookups %d' % st['lookups']]
        tail = '<br>' + ', '.join(bits)
        if st.get('last_error'):
            tail += '<br><span style="color:%s">%s</span>' % (self.c['warn'], html.escape(st['last_error']))
        return head + tail

    def tm_refresh(self):
        self.tm_rows = threatmem.load_traces()
        fill(self.tm_table, [(time.strftime('%Y-%m-%d %H:%M', time.localtime(t['ts'])), t['host'], t['agent'], threatmem.WHAT.get(t['type'], t['type']),
                              t['entity'], '%.2f' % t['risk'], t['action']) for t in self.tm_rows],
             [self.c['bad'] if t['action'] == threatmem.BLOCK else self.c['warn'] if t['action'] == threatmem.WARN else None for t in self.tm_rows])
        fc = threatfeed.client()
        if fc.maybe_sync_async():                                  # on, and the saved feed is over an hour old
            QTimer.singleShot(8000, self.tm_refresh)
        self.tm_feed_rows = fc.verified_list() if fc.enabled() else []
        fill(self.tm_feed_table, [({'ip': 'address', 'sha256': 'file', 'domain': 'domain'}[t['type']], t['indicator'], '%d%%' % round(t['confidence'] * 100),
                                   str(t['source_count']), str(t['network_count']), t['corroborated_by'] or '-',
                                   time.strftime('%Y-%m-%d', time.localtime(t['expires_at']))) for t in self.tm_feed_rows])
        txt = self.tm_status_text()
        self.tm_status.setText(txt)
        if hasattr(self, 'tm_set_status'):
            self.tm_set_status.setText(txt)

    def tm_show(self):
        rows = sorted({i.row() for i in self.tm_table.selectedItems()})
        if rows and rows[0] < len(self.tm_rows):
            self.tm_text.setPlainText(self.tm_rows[rows[0]]['text'])

    def tm_show_feed(self):
        rows = sorted({i.row() for i in self.tm_feed_table.selectedItems()})
        if rows and rows[0] < len(self.tm_feed_rows):
            t = self.tm_feed_rows[rows[0]]
            self.tm_text.setPlainText('%s %s (verified community threat; signature checked)\n\n%s' % (t['type'], t['indicator'], t['decision_trace']))

    def tm_lookup(self):
        q = self.tm_query.text().strip()
        if not q:
            self.say('Type an address, domain or SHA-256 hash first.'); return
        ev = {'agent': 'web_guard_agent', 'type': 'lookup'}
        g = threatfeed.guess(q)
        if g and g[0] == 'ip':
            ev['ip'] = g[1]
        elif g and g[0] == 'sha256':
            ev['hash'] = g[1]
        elif g:
            ev['domain'] = g[1]
        else:
            ev['account'] = q[:120]; ev['type'] = 'auth_fail'
        fc = threatfeed.client()
        self.say('Checking threat memory...')
        def work():
            import socket
            ev.update(ts=time.time(), host=socket.gethostname())
            tr = threatmem.app_engine().observe(ev, persist=False)
            text = tr['text']
            if fc.enabled() and g and not threatfeed.protected(*g):
                try:
                    res = fc.lookup(*g)
                    text += ('\n\nCyberShield Shared Threat Memory (signed answer, signature verified):\nVerdict: %s\n%s' % (
                        {'verified_threat': 'VERIFIED THREAT', 'not_listed': 'not listed', 'protected': 'protected (can never be listed)'}[res['verdict']],
                        res['decision_trace']))
                except threatfeed.FeedError as e:
                    text += '\n\nCyberShield Shared Threat Memory: %s' % e
            elif fc.enabled() and g:
                text += '\n\nCyberShield Shared Threat Memory: this is on the protected list (home network, DNS resolvers, update servers, big sites), so the community feed can never list it.'
            elif not fc.enabled():
                text += '\n\nCyberShield Shared Threat Memory is off, so only this computer\'s memory was checked.'
            return text
        def done(text):
            if isinstance(text, Exception):
                self.err('Threat Memory', text); return
            self.tm_text.setPlainText(text); self.tm_refresh(); self.say('Threat memory check done.')
        self.bg(work, done)

    def tm_settings_box(self):
        g = QGroupBox('CyberShield Shared Threat Memory'); f = QFormLayout(g)
        f.addRow(label('Optional and off by default. When on, CyberShield downloads the free community threat feed run by Veteran Prepper and checks every '
                       'entry\'s <b>digital signature</b> before using it. A threat is only listed after several independent CyberShield machines on '
                       'different networks reported it, it passed the protected list and an AI review. No account, no API key, no third party. '
                       'Off means CyberShield makes no network calls at all.', rich=True))
        self.tm_on = QCheckBox('Enable CyberShield Shared Threat Memory'); self.tm_on.setChecked(self.s.get('tm_enabled') is True)
        self.tm_on.toggled.connect(self.tm_toggle); f.addRow(self.tm_on)
        self.tm_contrib = QCheckBox('Contribute anonymized threat signals'); self.tm_contrib.setChecked(self.s.get('tm_contribute') is True)
        self.tm_contrib.setEnabled(self.s.get('tm_enabled') is True); self.tm_contrib.toggled.connect(self.tm_contrib_toggle); f.addRow(self.tm_contrib)
        f.addRow(label('Contributing sends only an attacker\'s internet address, a malware file\'s SHA-256 or a look-alike phishing domain, with the kind of '
                       'attack and a count, when this computer blocked it on its own. Never file names, user names, computer names, your own '
                       'addresses or anything on your home network. One computer\'s report is never published by itself.'))
        f.addRow(hrow(button('Test connection', self.tm_test), button('Sync verified feed now', self.tm_sync)))
        self.tm_set_status = label('', rich=True); f.addRow(self.tm_set_status)
        QTimer.singleShot(500, lambda: self.tm_set_status.setText(self.tm_status_text()))
        return g

    def tm_toggle(self, on):
        self.set_opt('tm_enabled', bool(on))
        if not on:
            self.set_opt('tm_contribute', False); self.tm_contrib.setChecked(False)
        self.tm_contrib.setEnabled(bool(on))
        self.say('CyberShield Shared Threat Memory is %s.' % ('on' if on else 'off; nothing leaves this computer'))
        if on:
            self.tm_sync()
        else:
            self.tm_refresh()

    def tm_contrib_toggle(self, on):
        self.set_opt('tm_contribute', bool(on) and self.s.get('tm_enabled') is True)
        self.say('Contributing anonymized threat signals is %s.' % ('on' if on else 'off'))
        self.tm_refresh()

    def tm_test(self):
        if not threatfeed.client().enabled():
            self.say('Turn on CyberShield Shared Threat Memory first.'); return
        self.say('Testing the threat feed connection...')
        def done(res):
            if isinstance(res, Exception):
                self.tm_set_status.setText('<b style="color:%s">\u26a0 %s</b>' % (self.c['warn'], html.escape(str(res)))); return
            self.tm_set_status.setText('<b style="color:%s">\u2714 %s</b>' % (self.c['accent'], html.escape(res)))
            self.say('Threat feed connection OK.')
        self.bg(lambda: threatfeed.client().test(), done)

    def tm_sync(self):
        if not threatfeed.client().enabled():
            self.say('Turn on CyberShield Shared Threat Memory first.'); return
        self.say('Syncing the verified threat feed...')
        def done(n):
            if isinstance(n, Exception):
                self.say('Threat feed sync failed: %s' % n)
            else:
                self.say('Verified threat feed synced: %d signed threat(s).' % n)
            self.tm_refresh()
        self.bg(lambda: threatfeed.client().sync(force=True), done)

    # ---------- misc ----------
    def closeEvent(self, ev):
        self.quitting = True
        if self.scan_job:
            self.scan_job.stop()
        root.CLIENT.stop()
        ev.accept()


def run():
    app = QApplication.instance() or QApplication(sys.argv)
    app.setApplicationName(APP_NAME); app.setDesktopFileName(APP_ID)
    s = S.load(); app.setStyleSheet(qss(resolve_colors(s.get('theme'))))
    w = Window()
    rc = app.exec()
    root.CLIENT.stop()
    return rc


def shared_memory_link(url, r):
    """Link Guard + CyberShield Shared Threat Memory: when it is on, a site in the signed community feed (or in this computer's
    own memory of attacks) is flagged before it opens. Never raises; makes no network call (uses the saved, verified feed)."""
    try:
        if not threatfeed.client().enabled() or not r.get('host'):
            return r
        tr = threatmem.app_observe(agent='web_guard_agent', type='link_click', domain=r['host'], suspicious=r['level'] != 'ok',
                                   lookalike=r['level'] == 'bad', force_recall=True)
        if tr.get('community_verified'):
            r = dict(r, level='bad', reasons=list(r.get('reasons') or []) + ['CyberShield Shared Threat Memory: this site is a verified community threat (signed; reported by %d machines on %d networks).' % (
                tr['community']['source_count'], tr['community']['network_count'])])
        elif tr.get('action') == threatmem.BLOCK and tr.get('hits'):
            r = dict(r, level='bad', reasons=list(r.get('reasons') or []) + ['Threat memory: this site was already reported as an attacker by your CyberShield detectors (risk %.2f).' % tr['risk']])
        elif tr.get('action') == threatmem.WARN and tr.get('hits') and r['level'] == 'ok':
            r = dict(r, level='warn', reasons=list(r.get('reasons') or []) + ['Threat memory: this site showed up in earlier risk signals (risk %.2f).' % tr['risk']])
    except Exception:
        pass
    return r

def open_link(url):
    """Link Guard entry point: check, then open in the real browser or warn."""
    r = linkcheck.check(url)
    if not linkguard.safe_url(url):
        r = dict(r, level='bad', reasons=['This is not a normal web link (only http and https links are opened).'] + list(r.get('reasons') or []))
    r = shared_memory_link(url, r)
    try:
        with open(os.path.join(data_dir(), 'logs', 'realtime.log'), 'a') as fh:
            fh.write('%s  Link Guard: %s -> %s\n' % (time.strftime('%Y-%m-%d %H:%M:%S'), r.get('host') or '(not a web address)', r['level']))   # host only: full links can carry login tokens
    except OSError:
        pass
    if r['level'] == 'ok':
        linkguard.open_in_browser(url); return 0
    app = QApplication.instance() or QApplication(sys.argv)
    app.setStyleSheet(qss(resolve_colors(S.load().get('theme'))))
    mb = QMessageBox(); mb.setWindowTitle('CyberShield Link Guard')
    mb.setIcon(QMessageBox.Icon.Critical if r['level'] == 'bad' else QMessageBox.Icon.Warning)
    mb.setText('<b>%s</b><br>%s' % ('This link looks dangerous.' if r['level'] == 'bad' else 'Be careful with this link.', url[:300]))
    mb.setInformativeText('\n'.join('\u2022 ' + x for x in r['reasons']))
    no = mb.addButton("Don't open (recommended)" if r['level'] == 'bad' else "Don't open", QMessageBox.ButtonRole.RejectRole)
    yes = mb.addButton('Open anyway' if r['level'] == 'bad' else 'Open', QMessageBox.ButtonRole.AcceptRole)
    if not linkguard.safe_url(url):
        yes.setEnabled(False)
    mb.setDefaultButton(no); mb.exec()
    if mb.clickedButton() == yes and linkguard.safe_url(url):
        linkguard.open_in_browser(url)
    return 0


def screenshots(outdir, scan_path=None, timeout=300, demo_rootkit=None):
    """Saves PNGs of the main pages (test reports). Never starts the admin service. Runs a real scan of scan_path if given."""
    os.makedirs(outdir, exist_ok=True)
    app = QApplication.instance() or QApplication(sys.argv)
    app.setStyleSheet(qss(COLORS['normal']))
    w = Window(screenshot_mode=True); w.resize(1120, 760); w.show()
    t0 = time.time()
    def pump(sec):
        end = time.time() + sec
        while time.time() < end:
            app.processEvents(); time.sleep(0.05)
    def shot(idx_or_widget, name):
        if isinstance(idx_or_widget, int):
            w.tabs.setCurrentIndex(idx_or_widget)
        else:
            w.tabs.setCurrentWidget(idx_or_widget)
        pump(0.6); w.grab().save(os.path.join(outdir, name))
    pump(5)
    shot(0, 'cybershield-about.png'); shot(1, 'cybershield-status.png')
    if scan_path:
        w.tabs.setCurrentWidget(w.scan_tab); w.start_scan([scan_path]); pump(1)
        while w.scan_job and w.scan_job.running() and time.time() - t0 < timeout:
            pump(0.5)
        pump(1); w.quarantine_selected(all_rows=True); pump(2)
    shot(w.scan_tab, 'cybershield-malware-detection.png')
    w.refresh_reports(); shot(4, 'cybershield-reports.png')
    w.ids_load(); pump(5); shot(6, 'cybershield-intrusion.png')
    if demo_rootkit:
        rows = risk.classify_all(risk.group_rkhunter(open(demo_rootkit).read()), {})
        w.rk_show('rkhunter (sample output)', rows)
    shot(7, 'cybershield-rootkit.png')
    w.vpn_checkup(); pump(4); shot(8, 'cybershield-vpn.png'); shot(9, 'cybershield-realtime.png')
    res = {'scan_state': w.scan_state.text(), 'found': w.scan_found.rowCount(), 'status': w.st_head.text(), 'ids': w.ids_state.text(), 'rk': w.rk_state.text()}
    w.quitting = True; w.close()
    return res
