# Work Order: CyberShield Design Playbook Redesign

## 1. Objective & Scope
Redesign CyberShield (`venuspcs/cybershield`, PyQt6 Linux and Windows desktop app, plus its `docs/index.html` project page) to comply with the VeteranPrepper Design Playbook (synthesizing Apple HIG, Google Material Design 3, Microsoft Fluent 2, IBM Carbon, Atlassian Design System, and Ant Design).
- **Leading system:** Fluent 2 (spacing, density, desktop control ergonomics) with Material Design 3 responsive breakpoints and Carbon/Ant table standards.
- **Preserved functionality:** Every existing feature stays intact — About/Donate (first-run only), Status, Malware Detection (ClamAV/Defender), Quarantine, Reports, Firewall, Intrusion Detection, Rootkit Check, Proton VPN (WireGuard), Real-time Protection & Link Guard, Verified Shared Threat Memory, and Settings.
- **Branch & delivery:** Commit to branch `design-playbook-redesign` and open a Pull Request. Do not merge, release, or publish.

## 2. Design System & Requirements
- **Color Roles & Contrast (Playbook §7):**
  - Replace harsh pure-black dark mode and low-contrast light mode accents with semantic role tokens (`bg`, `surface`, `surface_raised`, `border`, `border_strong`, `text`, `text_secondary`, `primary`, `on_primary`, `success`, `warning`, `danger`, `info`, `focus`).
  - Body text contrast >= 4.5:1 (aiming >= 7:1), large text >= 3:1, control borders & focus rings >= 3:1 in both Light and Dark themes (plus High Contrast preserved).
  - Theme-aware `RISK_COLORS` (no neon cyan/yellow text on light backgrounds).
- **Theme Switching:**
  - Follow system theme by default (`auto`), with an always-accessible header **Theme Toggle button** whose label shows the mode the user switches TO (`"Dark Mode"` while in Light, `"Light Mode"` while in Dark/High Contrast), synchronized with the Settings theme selector.
- **Spacing, Typography & Hierarchy (Playbook §3–4):**
  - Strict 4/8 px spacing scale (`4, 8, 12, 16, 24, 32 px`).
  - System font stack with clear desktop type scale (12/14/16/20/24 px), tabular numbers in tables, and full support for 200% text scaling without clipping or overlap.
- **Responsive Layout & Targets (Playbook §5, §8, §10):**
  - Replace non-wrapping horizontal button rows with a responsive `FlowLayout` so controls wrap cleanly at 320 px, 375 px, and 768 px and at 200% text scaling with zero horizontal page scrolling.
  - Accessible pointer/touch target sizes (min 36–40 px height on desktop, >= 8 px gaps), clear hover/pressed/disabled/focus states (`2px solid focus` distinct from selected), one primary button per view, and danger styling for destructive actions.
  - Remove the 20-second flashing red/gold border animation on the About Donate card (Playbook §13: no flashing; respect reduced motion).
- **Documentation & Copy Rules:**
  - Keep the prominent `"Help me keep this free - Sponsor Now"` CTA linking to `https://github.com/sponsors/venuspcs` in `README.md` and `docs/index.html`.
  - Present tense only; never use "off-grid", Payhip, or veteran hashtags.

## 3. Implementation Plan
1. Add responsive `FlowLayout` and semantic Design Playbook theme tokens (`COLORS`, `risk_colors(theme)`, `qss(c, font_scale)`) in `cybershield/gui.py`.
2. Add a clean top header bar to `Window` with app title/status pill and the Theme Toggle button (`"Dark Mode"` / `"Light Mode"`), synced with `build_settings` (Linux) and `WinWindow` (Windows in `cybershield/wingui.py`).
3. Update `box()`, `hrow()`, `button()`, `table()`, `build_about()`, and `wingui.py` to use semantic objectNames/roles (`primary`, `danger`, `infoBox`, `donateCard`, `donateBtn`) instead of hardcoded dark-only inline styles, and remove the flashing timer.
4. Update `docs/index.html` with Light/Dark theme support, a Theme Toggle button showing the mode to switch TO, Design Playbook spacing/type/contrast, and Sponsor CTA.
5. Fix the hardcoded `/workspace/cybershield-1.4.1` temp directory in `tests/test_141.py` so the unit test suite runs cleanly anywhere.

## 4. Verification & 14-Point Design Playbook Gate
- **Automated tests:** Full `unittest` suite (`tests/test_*.py`) passes with 0 failures/errors.
- **Security audit:** Check for hardcoded secrets, unsafe shell/injection patterns, and dependency/policy integrity.
- **14-Point Visual Gate (Headless PyQt6 + Xvfb):**
  - Capture screenshots in **Light** and **Dark** themes at **320 px, 375 px, 768 px, 1280 px, and 1440 px** window widths.
  - Capture **400% zoom** (320 px equivalent viewport) and **200% text scaling** (`CYBERSHIELD_FONT_SCALE=2.0`) screenshots.
  - Capture **Keyboard Focus** screenshot verifying visible focus ring distinct from selection and logical tab order.
  - Visually inspect screenshots like a human for button proportions, contrast, backgrounds, heading colors, wrapping, and layout flaws.
  - Save updated screenshots under `docs/screenshots/`.

## 5. Rollback & Release Gate
- All changes live solely on branch `design-playbook-redesign` in `venuspcs/cybershield`.
- Open a PR for Richard's review. Do not merge, tag, package, or publish until Richard explicitly approves.
