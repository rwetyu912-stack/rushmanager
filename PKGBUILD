# Maintainer: topi <topi@malas.local>
pkgname=rushmanager
pkgver=3.0.0
pkgrel=1
pkgdesc="Minimal process manager GUI in Rust (egui/eframe, optimized release)"
arch=('x86_64')
license=('MIT')
depends=('glibc' 'libx11' 'libxkbcommon' 'wayland' 'libgl' 'hicolor-icon-theme')
makedepends=('rust' 'cargo' 'pkgconf')
options=('!debug' '!strip')
source=("$pkgname-$pkgver.tar.gz")
sha256sums=('SKIP')

build() {
  cd "$srcdir/$pkgname-$pkgver"
  cargo build --release --offline
}

package() {
  cd "$srcdir/$pkgname-$pkgver"
  install -Dm755 "target/release/$pkgname" "$pkgdir/usr/bin/$pkgname"
  install -Dm644 "$pkgname.desktop" "$pkgdir/usr/share/applications/$pkgname.desktop"
  install -Dm644 LICENSE "$pkgdir/usr/share/licenses/$pkgname/LICENSE"
}
