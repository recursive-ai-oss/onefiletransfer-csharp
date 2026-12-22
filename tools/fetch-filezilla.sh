#!/bin/sh
# Fetches the FileZilla client and xdotool, which drives it, as Ubuntu 26.04 publishes them, checks each file against its
# SHA-256 and unpacks them into <directory>/root without installing anything. FileZilla (GPL) is only ever run.
# Usage: tools/fetch-filezilla.sh <directory>   (x86-64 Ubuntu 26.04 with the GTK 3 libraries)
set -eu
dir=${1:?usage: $0 <directory>}
mkdir -p "$dir/root"
cd "$dir"
while read -r sha path; do
    file=${path##*/}
    [ -f "$file" ] || { curl -fsSL -o "$file.part" "http://archive.ubuntu.com/ubuntu/$path" && mv "$file.part" "$file"; }
    echo "$sha  $file" | sha256sum -c --quiet -
    dpkg -x "$file" root
done <<'PACKAGES'
f263cf152a4b97401302b6869e8acfaa02a5faf01bddb386c7d5bab2412f2094 pool/universe/f/filezilla/filezilla_3.69.6-1_amd64.deb
e3c033ae0406eb4a0098d013e0c10f41f8cd8d80772c802accf3078a51d9862b pool/universe/f/filezilla/filezilla-common_3.69.6-1_all.deb
27cbc14a58f222b4c67e1278e229ffa4f9b49698034c6d93f4e8279325136f2c pool/universe/libf/libfilezilla/libfilezilla53_0.54.1-1_amd64.deb
ffaf2a5b53e3e5140915acc7714b09a07640045ac8bf9727d22c63e6221383a7 pool/universe/libf/libfilezilla/libfilezilla-common_0.54.1-1_all.deb
520287001f72a089991378bf2f16e14c0531cbafff12e81617a93c7dba3a3523 pool/universe/p/pugixml/libpugixml1v5_1.14-2build1_amd64.deb
6ddf86679ca6d33c80095cad905383a9062a80ed512471ded6ab8451366dce90 pool/universe/w/wxwidgets3.2/libwxbase3.2-1t64_3.2.9+dfsg-1_amd64.deb
455dd49d83fecbcc76d70f9e38ca330442b7962ac25d04dd52eec87aa1aa013c pool/universe/w/wxwidgets3.2/libwxgtk3.2-1t64_3.2.9+dfsg-1_amd64.deb
fda12b12adf99fa7d93cbc89baf53def35449e9ea04ec0f34dc5a92042a6a68f pool/universe/x/xdotool/xdotool_3.20160805.1-5.1build1_amd64.deb
b4edfb3fcb5a3b6bd2b407dbb6f7071c975db611e86774d8a3026a28133e96e5 pool/universe/x/xdotool/libxdo3_3.20160805.1-5.1build1_amd64.deb
PACKAGES
echo "$PWD/root"
