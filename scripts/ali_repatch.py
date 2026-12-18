#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""AliLoginCompat (alpha.7 改版) 维护脚本

做三件事：
  1. 给 libalilogincompat.so 的闲鱼状态块匹配打补丁：
     原版只接受 0x11 开头的 18 字节状态块；本机闲鱼实际发 0x00 开头。
     用 0xE7E4 处的零填充当 trampoline，接受 0x00 与 0x11 两种开头。
     (仅适用于 alpha.7 的原版二进制布局，已打过则跳过)
  2. 把淘宝/闲鱼 profile 更新到当前设备的安全库版本：
       - 库文件名 (libsgmainso-x.y.zzz.so)
       - 整库 SHA-256
       - append 函数偏移（在本机安全库里扫描 64 字节指令指纹得到）
     淘宝的 syscall_offset 置 0（对应的 env_compat/trace 功能我们不用）。
  3. 重新打包 APK 并调用 apksigner 重签名（ali_sign.p12，密码 android）。

用法：
  python3 ali_repatch.py \
      --apk AliLoginCompat-alpha7-installed.apk \
      --taobao-lib taobao_libsgmainso-6.8.261102.so \
      --idlefish-lib idlefish_libsgmainso-6.7.260202.so \
      --out AliLoginCompat-alpha7-patched.apk

之后在设备上（root）：
  pm uninstall io.github.lightjunction.alilogincompat
  pm install AliLoginCompat-alpha7-patched.apk
  在 LSPosed 里重新启用 + 勾选 淘宝 / 闲鱼
  写回 /data/misc/apexdata/.../prefs/io.github.lightjunction.alilogincompat/policy.xml
  （务必 chmod 644，否则模块读不到配置 configured=false）
注：卸载重装后模块 UID 会变，chown 要按新的 stat -c %u 结果。
"""
import argparse
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile

# ---- alpha.7 libalilogincompat.so 固定地址 ----
IDLE_MATCHER_ADDR = 0x193E8      # cmp w9, #0x11  (闲鱼分支)
CAVE_ADDR = 0xE7E4               # .rodata 零填充，可执行段内
ACCEPT_ADDR = 0x193F0
REJECT_ADDR = 0x19454
CMP_W9_11 = 0x7100453F           # cmp w9, #0x11
PATCHED_BRANCH = None            # 运行时计算


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


# ---------------- ELF helpers ----------------
class Elf:
    def __init__(self, data):
        self.d = data
        assert data[:4] == b'\x7fELF' and data[4] == 2
        phoff = struct.unpack_from('<Q', data, 0x20)[0]
        phentsize = struct.unpack_from('<H', data, 0x36)[0]
        phnum = struct.unpack_from('<H', data, 0x38)[0]
        self.loads = []
        for i in range(phnum):
            o = phoff + i * phentsize
            p_type = struct.unpack_from('<I', data, o)[0]
            if p_type != 1:
                continue
            p_flags = struct.unpack_from('<I', data, o + 4)[0]
            p_offset = struct.unpack_from('<Q', data, o + 8)[0]
            p_vaddr = struct.unpack_from('<Q', data, o + 16)[0]
            p_filesz = struct.unpack_from('<Q', data, o + 32)[0]
            self.loads.append((p_offset, p_vaddr, p_filesz, p_flags))

    def v2o(self, vaddr):
        for off, va, sz, _ in self.loads:
            if va <= vaddr < va + sz:
                return off + (vaddr - va)
        raise ValueError('vaddr %#x not in any LOAD' % vaddr)

    def o2v(self, off):
        for o, va, sz, _ in self.loads:
            if o <= off < o + sz:
                return va + (off - o)
        raise ValueError('offset %#x not in any LOAD' % off)

    def cstr(self, vaddr):
        o = self.v2o(vaddr)
        e = self.d.index(b'\0', o)
        return self.d[o:e].decode('utf-8', 'replace')


def parse_rela_relocations(path):
    """从 readelf -rW 解析 R_AARCH64_RELATIVE: place -> addend"""
    out = subprocess.run(['readelf', '-rW', path], capture_output=True, text=True).stdout
    rel = {}
    for line in out.splitlines():
        m = re.match(r'^([0-9a-f]+)\s+\S+\s+R_AARCH64_RELATIVE\s+([0-9a-f]+)', line.strip())
        if m:
            rel[int(m.group(1), 16)] = int(m.group(2), 16)
    return rel


def find_profile_base(elf, rel, package):
    """找 profile 结构基址：package 字段是指向包名字符串的 RELATIVE 指针。"""
    name = (package + '\0').encode()
    pos = elf.d.find(name)
    if pos < 0:
        raise ValueError('package string not found: ' + package)
    va = elf.o2v(pos)
    for place, target in rel.items():
        if target == va:
            return place  # package 字段地址 = 结构基址
    raise ValueError('no reloc points to package string')


def read_profile(elf, rel, base):
    d = elf.d
    out = {}
    for i, key in enumerate(['package_ptr', 'library_ptr', 'file_hash_ptr', 'append_offset',
                             'instruction_hash_ptr', 'syscall_offset', 'syscall_hash_ptr']):
        addr = base + i * 8
        if key in ('append_offset', 'syscall_offset'):
            out[key] = struct.unpack_from('<Q', d, elf.v2o(addr))[0]
        else:
            target = rel.get(addr)
            out[key] = elf.cstr(target) if target else ''
    return out


def write_ptr_string(elf, rel, field_addr, new_value):
    """覆写字段指向的字符串（要求长度不超过旧字符串）。"""
    old_addr = rel[field_addr]
    o = elf.v2o(old_addr)
    old = elf.cstr(old_addr)
    if len(new_value) > len(old):
        raise ValueError('new value longer than old string: %r > %r' % (new_value, old))
    pad = b'\0' * (len(old) - len(new_value))
    elf.d[o:o + len(old)] = new_value.encode() + pad
    return old


def find_append_offset(lib_bytes, instruction_hash):
    """在 lib 的可执行段里扫描 64 字节窗口，sha256 == instruction_hash。"""
    # 解析 lib 的 PT_LOAD 找可执行段
    phoff = struct.unpack_from('<Q', lib_bytes, 0x20)[0]
    phentsize = struct.unpack_from('<H', lib_bytes, 0x36)[0]
    phnum = struct.unpack_from('<H', lib_bytes, 0x38)[0]
    segs = []
    for i in range(phnum):
        o = phoff + i * phentsize
        if struct.unpack_from('<I', lib_bytes, o)[0] != 1:
            continue
        flags = struct.unpack_from('<I', lib_bytes, o + 4)[0]
        va = struct.unpack_from('<Q', lib_bytes, o + 16)[0]
        foff = struct.unpack_from('<Q', lib_bytes, o + 8)[0]
        fsz = struct.unpack_from('<Q', lib_bytes, o + 32)[0]
        if flags & 1:  # PF_X
            segs.append((foff, va, fsz))
    mv = memoryview(lib_bytes)
    for foff, va, fsz in segs:
        for off in range(foff, foff + fsz - 64 + 1, 4):
            if hashlib.sha256(mv[off:off + 64]).hexdigest() == instruction_hash:
                return va + (off - foff)
    return None


# ---------------- patch routines ----------------
def enc_b(pc, tgt):
    return 0x14000000 | (((tgt - pc) // 4) & 0x03FFFFFF)


def enc_cond(pc, tgt, cond):
    return 0x54000000 | ((((tgt - pc) // 4) & 0x7FFFF) << 5) | cond


def enc_cbz(pc, tgt, rt):
    return 0x34000000 | ((((tgt - pc) // 4) & 0x7FFFF) << 5) | rt


def enc_cmp(rn, imm):
    return 0x7100001F | ((imm & 0xFFF) << 10) | (rn << 5)


def patch_idlefish_matcher(d):
    """返回 True 如果这次做了 patch，False 如果已是打过补丁的状态。"""
    cur = struct.unpack_from('<I', d, IDLE_MATCHER_ADDR)[0]
    want_branch = enc_b(IDLE_MATCHER_ADDR, CAVE_ADDR)
    if cur == want_branch:
        return False
    if cur != CMP_W9_11:
        raise ValueError('idlefish matcher 地址内容不是已知的 cmp w9,#0x11: %#x（不是 alpha.7 布局？）' % cur)
    if d[CAVE_ADDR:CAVE_ADDR + 32] != b'\0' * 32:
        raise ValueError('cave 0x%X 不是零填充' % CAVE_ADDR)
    struct.pack_into('<I', d, IDLE_MATCHER_ADDR, want_branch)
    struct.pack_into('<I', d, CAVE_ADDR + 0, enc_cbz(CAVE_ADDR + 0, ACCEPT_ADDR, 9))
    struct.pack_into('<I', d, CAVE_ADDR + 4, enc_cmp(9, 0x11))
    struct.pack_into('<I', d, CAVE_ADDR + 8, enc_cond(CAVE_ADDR + 8, REJECT_ADDR, 1))
    struct.pack_into('<I', d, CAVE_ADDR + 12, enc_b(CAVE_ADDR + 12, ACCEPT_ADDR))
    return True


def update_profile(d, elf, rel, base, lib_path):
    info = read_profile(elf, rel, base)
    pkg = info['package_ptr']
    lib_bytes = open(lib_path, 'rb').read()
    new_hash = hashlib.sha256(lib_bytes).hexdigest()
    new_name = os.path.basename(lib_path)
    i = new_name.find('libsgmainso')
    if i > 0:
        new_name = new_name[i:]  # 允许文件名带 taobao_/idlefish_ 前缀
    instr_hash = info['instruction_hash_ptr']
    print('  [%s] instruction_hash=%s' % (pkg, instr_hash[:16] + '...'))
    new_off = find_append_offset(lib_bytes, instr_hash)
    if new_off is None:
        raise ValueError('在 %s 中找不到 64 字节指令指纹' % lib_path)
    print('  [%s] library %s -> %s' % (pkg, info['library_ptr'], new_name))
    print('  [%s] file_hash %s -> %s' % (pkg, info['file_hash_ptr'][:16] + '...', new_hash[:16] + '...'))
    print('  [%s] append_offset %#x -> %#x' % (pkg, info['append_offset'], new_off))
    # 写入
    write_ptr_string(elf, rel, base + 8, new_name)       # library 字段
    write_ptr_string(elf, rel, base + 16, new_hash)      # file_hash 字段
    struct.pack_into('<Q', d, elf.v2o(base + 24), new_off)
    if pkg == 'com.taobao.taobao':
        # syscall_offset 对应的 env 钩子功能不用，置 0 避免误校验
        struct.pack_into('<Q', d, elf.v2o(base + 40), 0)
        print('  [%s] syscall_offset -> 0' % pkg)
    return True


def rebuild_apk(src_apk, out_apk, lib_bytes):
    zin = zipfile.ZipFile(src_apk)
    zout = zipfile.ZipFile(out_apk, 'w')
    replaced = False
    for it in zin.infolist():
        data = zin.read(it.filename)
        if it.filename == 'lib/arm64-v8a/libalilogincompat.so':
            data = lib_bytes
            replaced = True
        zi = zipfile.ZipInfo(it.filename, date_time=it.date_time)
        zi.compress_type = it.compress_type
        zi.external_attr = it.external_attr
        zi.internal_attr = it.internal_attr
        zi.create_system = it.create_system
        zout.writestr(zi, data)
    zout.close()
    if not replaced:
        raise ValueError('APK 里没有 lib/arm64-v8a/libalilogincompat.so')


def sign_apk(unsigned, signed, ks='ali_sign.p12', ks_pass='android'):
    cmd = ['apksigner', 'sign', '--ks', ks, '--ks-type', 'PKCS12',
           '--ks-pass', 'pass:' + ks_pass, '--key-pass', 'pass:' + ks_pass,
           '--out', signed, unsigned]
    subprocess.run(cmd, check=True)
    v = subprocess.run(['apksigner', 'verify', '--print-certs', signed],
                       capture_output=True, text=True)
    print(v.stdout.splitlines()[0] if v.stdout else '(verify done)')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--apk', default='AliLoginCompat-alpha7-installed.apk')
    ap.add_argument('--taobao-lib', default='taobao_libsgmainso-6.8.261102.so')
    ap.add_argument('--idlefish-lib', default='idlefish_libsgmainso-6.7.260202.so')
    ap.add_argument('--out', default='AliLoginCompat-alpha7-patched.apk')
    ap.add_argument('--no-sign', action='store_true')
    args = ap.parse_args()

    work = tempfile.mkdtemp(prefix='ali_repatch_')
    try:
        with zipfile.ZipFile(args.apk) as z:
            so = z.read('lib/arm64-v8a/libalilogincompat.so')
        d = bytearray(so)
        elf = Elf(d)                      # 注意：后面改动同一份字节
        rela_path = os.path.join(work, 'libalilogincompat.so')
        open(rela_path, 'wb').write(d)
        rel = parse_rela_relocations(rela_path)

        print('[1] 闲鱼 matcher 补丁')
        changed = patch_idlefish_matcher(d)
        print('    ' + ('已应用' if changed else '已存在，跳过'))
        elf = Elf(d)

        for pkg, lib in (('com.taobao.taobao', args.taobao_lib),
                         ('com.taobao.idlefish', args.idlefish_lib)):
            if not lib:
                continue
            print('[2] 更新 profile: %s <- %s' % (pkg, lib))
            base = find_profile_base(elf, rel, pkg)
            update_profile(d, elf, rel, base, lib)

        unsigned = os.path.join(work, 'unsigned.apk')
        rebuild_apk(args.apk, unsigned, bytes(d))
        if args.no_sign:
            shutil.copy(unsigned, args.out)
            print('[3] 未签名输出 ->', args.out)
        else:
            print('[3] 签名 ->', args.out)
            sign_apk(unsigned, args.out)
        print('完成:', args.out, os.path.getsize(args.out), 'bytes')
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == '__main__':
    main()
