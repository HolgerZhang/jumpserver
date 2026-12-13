#!/bin/sh
# 用官方对应版本的 Lina 源码重建界面，运行时保留 Web 镜像原有的其他组件。
set -eu
here=$(CDPATH='' cd -- "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export VERSION=v5.2.1-ce.5 HUSKY=0
git clone -q --depth 1 --branch v5.2.1 "${LINA_REPO:-https://github.com/jumpserver/lina.git}" "$tmp/src"
cd "$tmp/src"
git apply "$here/lina-v5.2.1.patch"
cp "$here/AIOpsReminder.vue" src/layout/
cp "$here/AIOpsBinding.vue" src/views/profile/Security/
corepack yarn install --immutable
corepack yarn lint
sed -i.bak "s/version-dev/$VERSION/g" src/layout/components/NavHeader/About.vue
corepack yarn build:prod
mkdir "$tmp/web"
mv lina "$tmp/web/"
chmod -R a+rX "$tmp/web/lina"
cp "$here/Dockerfile.aiopsplus-web" "$tmp/web/Dockerfile"
docker build --platform linux/amd64 -t "${JMS_WEB_IMAGE:-aiopsplus/jumpserver-web:$VERSION}" "$tmp/web"
