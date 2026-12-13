# Maintainer: s-b-repo <s-b-repo@users.noreply.github.com>
# Arch Linux / AUR package build file.

pkgname=ctf-notifier
pkgver=0.2.0
pkgrel=1
pkgdesc="System-tray notifier and browser for CTFs with prizes, vouchers and other rewards"
arch=('any')
url="https://github.com/s-b-repo/ctf-notifier"
license=('MIT')
depends=(
    'python'
    'python-requests'
    'python-pillow'
    'python-pystray'
    'python-gobject'
    'python-xlib'
    'tk'
    'libnotify'
    'libappindicator-gtk3'
)
makedepends=(
    'python-pillow'
)
optdepends=(
    'gnome-shell-extension-appindicator: display the tray icon on GNOME'
    'libnotify: desktop popup notifications'
)
install="ctf-notifier.install"
source=(
    "git+https://github.com/s-b-repo/ctf-notifier.git#tag=v$pkgver"
)
sha256sums=(
    'SKIP'
)

package() {
    local src
    if [[ -d "$srcdir/$pkgname-$pkgver" ]]; then
        src="$srcdir/$pkgname-$pkgver"
    else
        src="$srcdir/$pkgname"
    fi

    cd "$src"

    python3 make_icon.py

    install -Dm0755 ctf_notifier.py \
        "$pkgdir/usr/share/$pkgname/ctf_notifier.py"
    install -Dm0755 make_icon.py \
        "$pkgdir/usr/share/$pkgname/make_icon.py"
    install -Dm0644 icon.png \
        "$pkgdir/usr/share/$pkgname/icon.png"
    install -Dm0644 icon.png \
        "$pkgdir/usr/share/icons/hicolor/256x256/apps/$pkgname.png"
    install -Dm0644 icon.png \
        "$pkgdir/usr/share/pixmaps/$pkgname.png"

    install -Dm0755 packaging/linux/$pkgname.launcher \
        "$pkgdir/usr/bin/$pkgname"
    install -Dm0644 packaging/linux/$pkgname.desktop \
        "$pkgdir/usr/share/applications/$pkgname.desktop"
    install -Dm0644 packaging/linux/$pkgname.service \
        "$pkgdir/usr/lib/systemd/user/$pkgname.service"

    install -Dm0644 README.md \
        "$pkgdir/usr/share/doc/$pkgname/README.md"
    install -Dm0644 LICENSE \
        "$pkgdir/usr/share/licenses/$pkgname/LICENSE"
}
