#!/usr/bin/env bash
# Скачивает PHP (сборка Alpine под musl, без ZTS) с расширениями, которые просят
# WordPress, Laravel и похожие, и их библиотеками; сверка — tools/alpine.sh →
# ~/.cache/wsos/dl-php/root. musl, libgcc и libstdc++ — из tools/fetch-musl.sh
# той же ветки Alpine.
#
# Обновление версий — отдельный коммит: новые версии и суммы здесь, затем
# tools/lock.sh, трасса (tools/php-trace.sh) и tools/test-php.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/alpine.sh
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
ALPINE=v3.24
PHP_PACKAGES=(
    "libzip 1.11.4-r2 316130f4d2588c19942d92f155c92fe4c92644237bcf8cadd020de1cb8cf829a"
    "php84 8.4.29-r0 de9c8f6177b1bc8d301ea74f06a144e891fd31b4f139f96c95e31399bc33ec33"
    "php84-bcmath 8.4.29-r0 f16ab2cf9e89b27b28f7fb0bb3b889be2c915c2f361945349a78e19ccb794de7"
    "php84-common 8.4.29-r0 3bc7d1a2cecb7aba645ee4259ed10b7746bc3109af819381e2a3eb8f36060353"
    "php84-ctype 8.4.29-r0 247399063a885782df3bd14032c0fe0c2885f9a6726b73cda5f381955bd7364e"
    "php84-curl 8.4.29-r0 1307b39c11ed47b43323c2a5aa0dacd825fcc60ea8a09cc8f57229ef0a50750f"
    "php84-dom 8.4.29-r0 df2a8f3ff4a280ead3793e4080ffcb1625c87badb7eb35a99c5b81522482ec89"
    "php84-exif 8.4.29-r0 d8144adf974f37d4eeecc7c479b59ce9f14635166c4dc778c2b7195b9b20838b"
    "php84-fileinfo 8.4.29-r0 d79c86ee2b7a641a00e395c1fc00f449870f21707d5226432150cbea17530131"
    "php84-gd 8.4.29-r0 779e37a5ce77e6c3ca23c651352de9c29b4d8695d7d86b9e171db0f35657a8b4"
    "php84-iconv 8.4.29-r0 3d2cd6f0ce0aa66a4e4a51d3679c96c027246d48d77ffa762907b941a09193b5"
    "php84-intl 8.4.29-r0 5a42f19838382ca8c462f3bbd3889e8d57cb34cba176bc20ee583a3babb36ea9"
    "php84-mbstring 8.4.29-r0 de271b206465a6c55cb72dee9edc527ff646de177978709749309a4b6e419d5e"
    "php84-mysqli 8.4.29-r0 e737044a270941feb3fc60c681eb03e1e620e86e4abf1ffbea8f9e38e5572570"
    "php84-mysqlnd 8.4.29-r0 03388ed9f8a0c76f1b346bc8453b8e19e10cbfb184b22f39e0003e8da6654939"
    "php84-opcache 8.4.29-r0 0dc3d79432287d08b92e76c6d1df9701d7110609e6dca47dd1242aef1c00e531"
    "php84-openssl 8.4.29-r0 b74426e3c5d92e0f63ba0d4f5c7df7daded0bce9b0f96c0fc929eb1c23dc9760"
    "php84-pdo 8.4.29-r0 be749f504fd11199cee425f165d2ee6a98c794e5f0ff45a42c0b263788d41bee"
    "php84-pdo_mysql 8.4.29-r0 08af29b09d459ad8c843d4d779c9d26d758d58994f9fccbd7e45b8007eb82a7a"
    "php84-pdo_pgsql 8.4.29-r0 0387cc803ae782eec2d37eddae4516974fa41be29eaac1b55c4297f3e75ea4d1"
    "php84-pdo_sqlite 8.4.29-r0 ad5e2b7268228f2fd15138677d79b3c5026efcb7fb176808472089a9e5445e3e"
    "php84-phar 8.4.29-r0 93c497412c4539ccb5cc82a913d85f025afb44d1a3eedca29a236713ab95723d"
    "php84-posix 8.4.29-r0 e08b0e238051104645778fe0ae33424c4e2f632bae363455013ee920986bf23e"
    "php84-session 8.4.29-r0 74d2cae2fb1365c95d99ccb52c2843a4a16d11fb974bde6f907adb0d9756c265"
    "php84-simplexml 8.4.29-r0 721f4b9ec762ffe0ff85e55c2bb2a51cece4f625285d865b873d678b25ebea23"
    "php84-sockets 8.4.29-r0 548d2167de0ee25727d8b96f4de7cc01162f665b258fbae7321ac892646f520e"
    "php84-sodium 8.4.29-r0 55767c005f8ab1846e96ea7aa3c4db532d10ff5d1640ea4dd628c0967bce747f"
    "php84-sqlite3 8.4.29-r0 87b2d775ad6a762bf0a874aa15fcdd460c5ba2f5a1cc949fc2e908637242f70e"
    "php84-tokenizer 8.4.29-r0 97669cf200f17b0065500d534b5d8936cad4c23f45319a8db94930263fc1f588"
    "php84-xml 8.4.29-r0 77b2b77966550207c03f5abfc5aff0d0d463ae76fc1db420729fa598cc0dec1e"
    "php84-xmlreader 8.4.29-r0 be6f0fef2f52bfd1596e9d6f29385fcda1cd0e73cb31d88bc7e6c8a248e32f21"
    "php84-xmlwriter 8.4.29-r0 3d90cb1a4c3465d90a16743106148c7d111a55feebc5e1fdcf04cf98138a3adf"
    "php84-xsl 8.4.29-r0 bd45ca63ccee8c1310918bcd9629380157a8a31b4f94228c8be96ebb34ae6cb2"
    "php84-zip 8.4.29-r0 a575c51ce4653001fbe4fa2ba195bcf9f4d103ce3b21537d8a6d3542cbaf9688"
)
# Библиотеки расширений.
PHP_LIBRARIES=(
    "aom-libs 3.14.1-r0 075ea8eafeb9cca01aa158e54e3fea962834dc73bbddacceb522bceb5bdbfd35"
    "argon2-libs 20190702-r5 de20354a44a97c2a625edf37a95e9611fcc0b4b4215161ee91ef1cd3d4ae1da2"
    "brotli-libs 1.2.1-r0 62a7e37e43bbfc1f8525a00ad2125fd5897135dc93b849733884cb78ffd8e26c"
    "c-ares 1.34.9-r0 3539a3e11c1ef1516117d8179a546ac882086e94e0d78ad51d687b3fa2b3b5f2"
    "ca-certificates-bundle 20261020-r0 bb008f6d214b6af7576324659856fb63dc8dcb4373f8345ff706388696f1254d"
    "freetype 2.14.3-r0 09d76fde675a9ca3cfeb83d72fb09cb2e9ccf79b2937daa05a1af9a37a6b7815"
    "icu-data-full 78.1-r0 10d50d0bc39e4d702ad54c5b52e4721fda07cd7e9702938ee64d126aefcf42b5"
    "icu-libs 78.1-r0 ef9a3035f23886cf0da5869902c736a775cf3db151ae1ab7f1406e2a0f84bd64"
    "libavif 1.4.1-r0 f7086bf6e2d1ad1b265038d94ae8d66eccefbead5eac013f455c6763cb50a481"
    "libbsd 0.12.2-r0 407597c04b41dbfe8a05b35d45a3453e32fae7df84aed3a06ff48dd4df1338b6"
    "libbz2 1.0.8-r6 2737e2b23ed08d4911ee62cd0163b5f4bf0379cacf4dc35b23a00209584c98fd"
    "libcrypto3 3.5.10-r0 4d83ddbbfb98473a7a203abcef0388a1ded210d9e08d9605cc3efb1f5904c817"
    "libcurl 8.23.0-r0 1f70ca404818805a6465b615bbfe84ef861488a963d7e630108ebd7fbaa51665"
    "libdav1d 1.5.3-r0 40a2b1b92cdcc6fd295934f799ee80ef67e2e384097624d565c6222d827f8480"
    "libedit 20260508.3.1-r1 dfb62b3fb06346a525ffea788c6a48a0581d61a89014f57885b84b1df5a365c0"
    "libice 1.1.2-r0 08daa589d57149b52b00c666b4009212aa3af95021ebdb2a359555c9bcaa76e1"
    "libidn2 2.3.8-r0 7d038ac558dde464964b033ce5126dd2eaf84cc414dc15e77c5424a321d0ebee"
    "libjpeg-turbo 3.1.3-r0 6299627dd0a9156a7463511e4915a6294dfb592d8b4bdf85e55265adf1b8ea04"
    "libmd 1.2.0-r0 f6d68d072fcefc8edd4ffe3afc341ca391f8a9a209130628fb065d98b18a2792"
    "libncursesw 6.6_p20260516-r0 cf8caa8a88bc4ce9d9e395567fefaf9ef7fbd55c50ae6155b35c1b58f3755023"
    "libpng 1.6.59-r0 d16aeb0597f2bc43e0583ac9ff779388ec160c3e22568b640122e94ba55be6d7"
    "libpq 18.7-r0 b91369ece17e3863a7a737b2e6e9b21c94853bcc2fe38cde2a4e9a0253da9ad7"
    "libpsl 0.21.5-r3 ec665a344b6e887f00f0a47015cc732c3a281b69e84641dc8662ea234fde6cdb"
    "libsharpyuv 1.6.0-r0 34621ff53f43030d24d1224fe9cb53b1590ab614cbce6080005cde703e6c874a"
    "libsm 1.2.6-r0 dd7eff58a46fd60e4afee9c7c1c3508920b0e1d6560129e59aee82329f68afc8"
    "libsodium 1.0.22-r0 9104e01a043d92f1f646e5750a6ba9d8a030f4d87f6c5690e8a015f0d9a4ab73"
    "libssl3 3.5.10-r0 f854b75592662f5cf4057386deda2af70b88cf24c688ab516c45bb08039534a4"
    "libunistring 1.4.2-r0 3aa6030e603e34d96192742f327c0509f409c6769ce2e7b1463685dede38d714"
    "libuuid 2.42.3-r1 8306e5bb577696c9069fe1dfd9e1dcc39d2d481c6a1b0e707fd03c3e21aa6aa2"
    "libwebp 1.6.0-r0 dc50c0280348330bb113079331c4a35d85e28351c7baa9268ee346aad8398288"
    "libx11 1.8.14-r0 016efc189c6d566061ffe206ed0780e32686c1a8c832a3917d35d2c66d61a40f"
    "libxau 1.0.12-r0 3506cdba7ed916a6f814a010fbb127dbfdae4147107f64a15f5fa2651c5d8510"
    "libxcb 1.17.0-r2 7935d5ad9c7137b7b3f1292d62f55f7e0cc5c919155218c3060ea46503b3f211"
    "libxdmcp 1.1.5-r1 2a93f44f3f85c1eda9ed53691c35d0742b5fcd8e0057cd7380934025936cbf6f"
    "libxext 1.3.7-r0 8afe1ee6ab8cb656e12f20dc5b7fb2d4103faee4a38298b94f26ab52e597cbc8"
    "libxml2 2.13.9-r5 b7d56295eab909875e724992b53ccc242fa792b40d682f303595f958a97b0224"
    "libxpm 3.5.20-r0 1ed312a00abac5a5840c1f3721921ea8183e664566c19763ed00aa9f35bb2178"
    "libxslt 1.1.43-r4 40e6cc7d09ce1e69421c2b37e1da4e9afef486843f21c3a79339cd6d93c1c617"
    "libxt 1.3.1-r0 08b167b05ac7dfb892421876cc2467214208b83b2960a9f49e84f9dbcf36e812"
    "libyuv 0.0.1928-r0 f72ec03d1a1db08f7efa2d005765783e73188397a64e41090702105856b347b6"
    "ncurses-terminfo-base 6.6_p20260516-r0 ce83be6d0bd10584a53c3a5868cc1595ce5f0f8e0b621f8f7f70b6144e521fc9"
    "nghttp2-libs 1.70.0-r0 f0c4014eb2f10308dcdfd84cd49c121673c7b78cb8182b6e7a1388d8ae112a3b"
    "oniguruma 6.9.10-r0 5860ef9fd15b8e675278483d1b05d0efd043450b9f1b618647cb1b4f43d53a06"
    "pcre2 10.49-r0 2919897914820f42a17a8d7d37df310d2dfad1c82ebe5f539cc5c765f916752a"
    "sqlite-libs 3.54.1-r1 62a785ac27234323eff314f85dde8ab5f90b5a85874d7823e796707a77b209e5"
    "xz-libs 5.8.5-r0 5cd1ac132a17db86562fa5858331739d54e07186981595dd7e878e25f9f7af2c"
    "zlib 1.4-r0 7b05bc778b8b25cd880835b40114182bd4d1581717504d0129c810c0a14291cb"
    "zstd-libs 1.6.0-r1 69243fd7b0633f20fee47ccf566ecfe2802a7a9d18700f10abc54aa8060774ab"
)
# Заголовки для своего расширения (tools/php-ext.sh); в образ не попадают.
PHP_HEADERS=("php84-dev 8.4.29-r0 e1f76c4c70974c55c3797e08766f2bc3fa771db593ed5e6992d84d66d9d72701")
MUSL_HEADERS=("musl-dev 1.2.6-r5 4e328d5efa22ae7826d08fa7f81fb799c5c5c2a9e64c4a408c537552dbd563e6")
[[ ${1:-} == --print-pins ]] && {
    for p in "${PHP_PACKAGES[@]}" "${PHP_HEADERS[@]}"; do echo "alpine-$ALPINE-community $p"; done
    for p in "${PHP_LIBRARIES[@]}" "${MUSL_HEADERS[@]}"; do echo "alpine-$ALPINE $p"; done
    exit 0
}
# Рядом, а кэш подменяется в конце: оборвавшаяся закачка его не портит.
mkdir -p "$cache"
dl=$(mktemp -d "$cache/dl-php.XXXXXX")
trap 'rm -rf "$dl"' EXIT
alpine_fetch "$dl" community "${PHP_PACKAGES[@]}"
alpine_fetch "$dl" main "${PHP_LIBRARIES[@]}"
alpine_fetch "$dl/dev" community "${PHP_HEADERS[@]}"
alpine_fetch "$dl/dev" main "${MUSL_HEADERS[@]}"
cache_replace "$dl" "$cache/dl-php"
echo "php: $cache/dl-php/root/usr/bin/php84"
