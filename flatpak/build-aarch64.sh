set -e
V=$(python3 -c "import sys; sys.path.insert(0, '/workspace/cybershield-src'); from cybershield import VERSION; print(VERSION)")
S=/workspace/cybershield-src; D=/workspace/cybershield-arm/build-dir; rm -rf $D repo-arm
flatpak build-init --arch=aarch64 $D io.github.venuspcs.CyberShield org.freedesktop.Sdk org.freedesktop.Platform 25.08
F=$D/files; SP=$F/lib/python3.13/site-packages; mkdir -p $SP
for w in wheels/*.whl; do unzip -q -o $w -d $SP; done
rm -rf $SP/PyQt6/Qt6/qml $SP/PyQt6/Qt6/lib/libQt6WebEngine* $SP/PyQt6/Qt6/lib/libQt6Quick3D* $SP/PyQt6/Qt6/lib/libQt6Pdf* $SP/PyQt6/Qt6/translations/qtwebengine*
cd $S
mkdir -p $F/lib/cybershield $F/share/cybershield
cp -r cybershield $F/lib/cybershield/; find $F/lib/cybershield -name __pycache__ -prune -exec rm -rf {} +
cp -r assets $F/share/cybershield/
install -Dm755 flatpak/cybershield.sh $F/bin/cybershield
install -Dm644 flatpak/io.github.venuspcs.CyberShield.desktop -t $F/share/applications
install -Dm644 flatpak/io.github.venuspcs.CyberShield.LinkGuard.desktop -t $F/share/applications
install -Dm644 flatpak/io.github.venuspcs.CyberShield.metainfo.xml -t $F/share/metainfo
install -Dm644 assets/icon.svg $F/share/icons/hicolor/scalable/apps/io.github.venuspcs.CyberShield.svg
for s in 16 24 32 48 64 128 256 512; do install -Dm644 assets/icons/${s}x${s}/io.github.venuspcs.CyberShield.png -t $F/share/icons/hicolor/${s}x${s}/apps; done
install -Dm644 LICENSE $F/share/licenses/cybershield/LICENSE
cd /workspace/cybershield-arm
flatpak build-finish $D --command=cybershield --share=ipc --socket=wayland --socket=fallback-x11 --talk-name=org.freedesktop.Flatpak --talk-name=org.kde.StatusNotifierWatcher --talk-name=org.freedesktop.Notifications --filesystem=home --filesystem=/media --filesystem=/run/media --filesystem=/mnt --filesystem=xdg-config/autostart:create --share=network 2>&1 | tail -3
flatpak build-export --arch=aarch64 repo-arm $D 2>&1 | tail -3
flatpak build-bundle --arch=aarch64 repo-arm /workspace/cybershield-build/CyberShield-$V-aarch64.flatpak io.github.venuspcs.CyberShield --runtime-repo=https://dl.flathub.org/repo/flathub.flatpakrepo
ls -la /workspace/cybershield-build/CyberShield-$V-*.flatpak
diff /workspace/cybershield-src/flatpak/build-dir/metadata $D/metadata && echo META_SAME
