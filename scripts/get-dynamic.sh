#!/bin/sh
# Downloads the pinned Alpine musl userland the ext2 image ships: a
# dynamically linked PIE busybox and the musl loader/libc pair under
# /lib. Skips work when the tree is already in place.
set -eu

ALPINE=https://dl-cdn.alpinelinux.org/alpine/v3.21/main/x86_64
BUSYBOX_APK=busybox-1.37.0-r15.apk
MUSL_APK=musl-1.2.5-r12.apk
DASH_APK=dash-0.5.12-r2.apk
COREUTILS_APK=coreutils-9.5-r2.apk
LIBCRYPTO_APK=libcrypto3-3.3.7-r2.apk
LIBATTR_APK=libattr-2.5.2-r2.apk
LIBACL_APK=acl-libs-2.3.2-r1.apk
UTMPS_APK=utmps-libs-0.1.2.3-r2.apk
ENV_APK=coreutils-env-9.5-r2.apk
SKALIBS_APK=skalibs-libs-2.14.3.0-r0.apk
BUSYBOX_SHA=67e1e173513bb4d066b8961c3c3c445822567a744d5ed3b3a2c1eb384077cd5c
MUSL_SHA=abfcfe822d37bb6fa621d7d682e26eba95152c642dc5619b768b4e4a9789133e
DASH_SHA=e633e98bd8a1b774400489f417802a25f9ce2df5ed0b3466bf2f6c5528651ab2
COREUTILS_SHA=e5c4b3445610117b76f54916c280da21a1642da1b9abd8653455ab17ff7a065b
LIBCRYPTO_SHA=3c6fb1c90a974ef0fc83687868712340ca3df3ef5206cfc79fd81ff16f22596a
LIBATTR_SHA=372689c44dcd5dbf824cc3ff3c465a4a0f5cdb4d4428232f53196e1c766daf5e
LIBACL_SHA=97aa6d629b26a4329757aa82629ce283710e78b0edc4ac26117246bac037591d
UTMPS_SHA=17b33292e4b080eef9798e73575a6d96c24bc97ad38d78ba4732a9c75096975d
ENV_SHA=ec7e1157a303d7c556f8a4c9eb735feb53dea533aa21342ddfc35da401879b47
SKALIBS_SHA=10c8ca82df402bcf01dd1ac00277ee105a6e7528ab182a0dde4a15a20e32ce97
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
DEST="$ROOT/third_party/dyn"

if [ ! -f "$DEST/bin/busybox" ] || [ ! -f "$DEST/lib/ld-musl-x86_64.so.1" ] || [ ! -f "$DEST/bin/dash" ] || [ ! -f "$DEST/bin/coreutils" ] || [ ! -f "$DEST/lib/libcrypto.so.3" ] || [ ! -f "$DEST/bin/env" ] || [ ! -f "$DEST/lib/libskarnet.so.2.14" ]; then
    mkdir -p "$DEST"
    curl -fL "$ALPINE/$BUSYBOX_APK" -o "$DEST/busybox.apk"
    curl -fL "$ALPINE/$MUSL_APK" -o "$DEST/musl.apk"
    curl -fL "$ALPINE/$DASH_APK" -o "$DEST/dash.apk"
    curl -fL "$ALPINE/$COREUTILS_APK" -o "$DEST/coreutils.apk"
    curl -fL "$ALPINE/$LIBCRYPTO_APK" -o "$DEST/libcrypto.apk"
    curl -fL "$ALPINE/$LIBATTR_APK" -o "$DEST/libattr.apk"
    curl -fL "$ALPINE/$LIBACL_APK" -o "$DEST/libacl.apk"
    curl -fL "$ALPINE/$UTMPS_APK" -o "$DEST/utmps.apk"
    curl -fL "$ALPINE/$ENV_APK" -o "$DEST/env.apk"
    curl -fL "$ALPINE/$SKALIBS_APK" -o "$DEST/skalibs.apk"
    echo "$BUSYBOX_SHA  $DEST/busybox.apk" | sha256sum -c - > /dev/null 2>&1 || {
        echo "busybox apk checksum mismatch, refusing" >&2
        exit 1
    }
    echo "$MUSL_SHA  $DEST/musl.apk" | sha256sum -c - > /dev/null 2>&1 || {
        echo "musl apk checksum mismatch, refusing" >&2
        exit 1
    }
    echo "$DASH_SHA  $DEST/dash.apk" | sha256sum -c - > /dev/null 2>&1 || {
        echo "dash apk checksum mismatch, refusing" >&2
        exit 1
    }
    echo "$COREUTILS_SHA  $DEST/coreutils.apk" | sha256sum -c - > /dev/null 2>&1 || {
        echo "coreutils apk checksum mismatch, refusing" >&2
        exit 1
    }
    echo "$LIBCRYPTO_SHA  $DEST/libcrypto.apk" | sha256sum -c - > /dev/null 2>&1 || {
        echo "libcrypto apk checksum mismatch, refusing" >&2
        exit 1
    }
    echo "$LIBATTR_SHA  $DEST/libattr.apk" | sha256sum -c - > /dev/null 2>&1 || {
        echo "libattr apk checksum mismatch, refusing" >&2
        exit 1
    }
    echo "$LIBACL_SHA  $DEST/libacl.apk" | sha256sum -c - > /dev/null 2>&1 || {
        echo "libacl apk checksum mismatch, refusing" >&2
        exit 1
    }
    echo "$UTMPS_SHA  $DEST/utmps.apk" | sha256sum -c - > /dev/null 2>&1 || {
        echo "utmps apk checksum mismatch, refusing" >&2
        exit 1
    }
    echo "$ENV_SHA  $DEST/env.apk" | sha256sum -c - > /dev/null 2>&1 || {
        echo "env apk checksum mismatch, refusing" >&2
        exit 1
    }
    echo "$SKALIBS_SHA  $DEST/skalibs.apk" | sha256sum -c - > /dev/null 2>&1 || {
        echo "skalibs apk checksum mismatch, refusing" >&2
        exit 1
    }
    # Unpack the two binaries the image needs; the musl package carries
    # the loader as a real file with libc a symlink onto it - the same
    # shape a real Alpine root has, and the identity musl checks when
    # its loader decides libc is already in.
    tmp="$DEST/apk"
    rm -rf "$tmp"
    mkdir -p "$tmp"
    tar xzf "$DEST/busybox.apk" -C "$tmp" bin/busybox 2>/dev/null
    tar xzf "$DEST/musl.apk" -C "$tmp" lib 2>/dev/null
    tar xzf "$DEST/dash.apk" -C "$tmp" usr/bin/dash 2>/dev/null
    tar xzf "$DEST/coreutils.apk" -C "$tmp" usr/bin/coreutils 2>/dev/null
    tar xzf "$DEST/libcrypto.apk" -C "$tmp" usr/lib/libcrypto.so.3 2>/dev/null
    tar xzf "$DEST/libattr.apk" -C "$tmp" usr/lib/libattr.so.1.1.2502 2>/dev/null
    tar xzf "$DEST/libacl.apk" -C "$tmp" usr/lib/libacl.so.1.1.2302 2>/dev/null
    tar xzf "$DEST/utmps.apk" -C "$tmp" usr/lib/libutmps.so.0.1.2.3 2>/dev/null
    tar xzf "$DEST/env.apk" -C "$tmp" usr/bin/env 2>/dev/null
    tar xzf "$DEST/skalibs.apk" -C "$tmp" usr/lib/libskarnet.so.2.14.3.0 2>/dev/null
    mkdir -p "$DEST/bin" "$DEST/lib"
    cp "$tmp/bin/busybox" "$DEST/bin/busybox"
    cp "$tmp/usr/bin/dash" "$DEST/bin/dash"
    cp "$tmp/usr/bin/coreutils" "$DEST/bin/coreutils"
    cp "$tmp/usr/lib/libcrypto.so.3" "$DEST/lib/libcrypto.so.3"
    cp "$tmp/usr/lib/libattr.so.1.1.2502" "$DEST/lib/libattr.so.1"
    cp "$tmp/usr/lib/libacl.so.1.1.2302" "$DEST/lib/libacl.so.1"
    cp "$tmp/usr/lib/libutmps.so.0.1.2.3" "$DEST/lib/libutmps.so.0.1"
    cp "$tmp/usr/bin/env" "$DEST/bin/env"
    cp "$tmp/usr/lib/libskarnet.so.2.14.3.0" "$DEST/lib/libskarnet.so.2.14"
    cp "$tmp/lib/ld-musl-x86_64.so.1" "$DEST/lib/ld-musl-x86_64.so.1"
    ln -sf ld-musl-x86_64.so.1 "$DEST/lib/libc.musl-x86_64.so.1"
    rm -rf "$tmp" "$DEST/busybox.apk" "$DEST/musl.apk" "$DEST/dash.apk" "$DEST/coreutils.apk" "$DEST/libcrypto.apk" "$DEST/libattr.apk" "$DEST/libacl.apk" "$DEST/utmps.apk" "$DEST/env.apk" "$DEST/skalibs.apk"
fi

echo "dynamic userland ready in $DEST"
