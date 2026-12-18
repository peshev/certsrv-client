pkgname=python-certsrv-client
_pypi_name=certsrv-client
pkgver=0.0.1
pkgrel=1
pkgdesc='CLI tool to issue certificates using the MS ADCS CertSrv web application'
arch=('any')
url='https://github.com/peshev/certsrv-client'
license=('MIT')
depends=(
  'python'
  'python-certsrv'
)
makedepends=(
  'python-build'
  'python-installer'
  'python-wheel'
  'python-setuptools'
)
source=("https://files.pythonhosted.org/packages/source/${_pypi_name:0:1}/${_pypi_name}/${_pypi_name}-${pkgver}.tar.gz")
sha256sums=('REPLACE_WITH_SHA256')

build() {
  cd "${_pypi_name}-${pkgver}"
  python -m build --wheel --no-isolation
}

package() {
  cd "${_pypi_name}-${pkgver}"
  python -m installer --destdir="$pkgdir" dist/*.whl

  install -Dm644 LICENSE \
    "$pkgdir/usr/share/licenses/$pkgname/LICENSE"
}
