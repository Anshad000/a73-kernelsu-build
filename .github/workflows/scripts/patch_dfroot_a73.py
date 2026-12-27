#!/usr/bin/env python3
"""Patch DFRoot v4.7 for the SM-A736B KernelSU route.

Usage:
    python3 patch_dfroot_a73.py <path-to-DFRoot-source-root>

Applies:
  - lkm/dfroot.c            5.4 selinux_enforcing fallback
  - app/src/main/jni/exp.c  embeds + selects dfroot-android11-5.4.ko
  - app/src/main/jni/CMakeLists.txt  adds the ko to KO_FILES
  - app/src/main/jni/bootstrap.c     stages .ksud-stage, passes --kmi android11-5.4
  - app/src/main/java/df/root/ExploitRunner.java  stages DFRoot's bundled libksud.so
  - app/build.gradle.kts             pins NDK 29.0.14206865

Idempotent: running it twice is safe.
"""
import pathlib
import re
import sys

NEW_SELINUX_BLOCK = """    // Disable SELinux.
    // Samsung 5.4's struct selinux_state starts with 'disabled', while
    // enforcement is controlled by the global selinux_enforcing int.
    int *selinux_enforcing = (int *)get_addr("selinux_enforcing");
    if (selinux_enforcing) {
        WRITE_ONCE(*selinux_enforcing, 0);
        pr_info("dfroot: selinux_enforcing cleared\\n");
    }

    selinux_state = (bool *)get_addr("selinux_state");
    if (selinux_state) {
        WRITE_ONCE(*selinux_state, false);
        if (selinux_state[1]) {
            selinux_state[1] = false;
        }
        pr_info("dfroot: selinux_state cleared\\n");
    }

    // Patch the SELinux checks themselves if the enforcement write was a
    // no-op (CONFIG_SECURITY_SELINUX_DEVELOP=n / RKP) or the symbol is absent.
    if (!selinux_enforcing || READ_ONCE(*selinux_enforcing)) {
"""

KO_INCBIN = (
    '    ".global dfroot_ko_11_5_4_start\\n.global dfroot_ko_11_5_4_end\\n"\n'
    '    "dfroot_ko_11_5_4_start:\\n.incbin \\"ko/dfroot-android11-5.4.ko\\"\\n'
    'dfroot_ko_11_5_4_end:\\n"\n'
)

KSUD_STAGE_HELPER = """static int stage_ksud_for_late_load(void)
{
    mkdir("/data/adb", 0755);
    mkdir("/data/adb/modules", 0755);

    int in = open(KSUD_STAGE, O_RDONLY | O_CLOEXEC);
    if (in < 0)
        return -1;
    int out = open("/data/local/tmp/.ksud-stage",
                   O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0755);
    if (out < 0) {
        close(in);
        return -1;
    }

    char buf[65536];
    ssize_t n;
    int rc = 0;
    while ((n = read(in, buf, sizeof(buf))) > 0) {
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = write(out, buf + off, (size_t)(n - off));
            if (w <= 0) {
                rc = -1;
                break;
            }
            off += w;
        }
        if (rc)
            break;
    }
    if (n < 0)
        rc = -1;
    close(in);
    close(out);

    if (rc == 0) {
        chown("/data/local/tmp/.ksud-stage", 0, 0);
        chmod("/data/local/tmp/.ksud-stage", 0755);
    }
    return rc;
}

"""


PROBE_C = """static void probe_module_versions(const char *path)
{
    uint8_t hdr[64];
    uint64_t e_shoff, str_off, str_size, vers_off = 0, vers_size = 0;
    uint16_t e_shentsize, e_shnum, e_shstrndx;
    uint8_t *sh = NULL, *strtab = NULL, *vers = NULL;

    if (read_vendor_content(0, hdr) != 0) {
        printf("probe: read ELF header failed\\n");
        return;
    }
    if (hdr[0] != 0x7f || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F') {
        printf("probe: not ELF\\n");
        return;
    }
    memcpy(&e_shoff, hdr + 0x28, 8);
    memcpy(&e_shentsize, hdr + 0x3a, 2);
    memcpy(&e_shnum, hdr + 0x3c, 2);
    memcpy(&e_shstrndx, hdr + 0x3e, 2);
    printf("probe: ELF shoff=%llu shentsize=%u shnum=%u shstrndx=%u\\n",
           (unsigned long long)e_shoff, e_shentsize, e_shnum, e_shstrndx);
    if (e_shentsize != 64 || e_shnum > 128 || e_shstrndx >= e_shnum)
        return;

    size_t shsz = (size_t)e_shnum * 64;
    sh = calloc(1, shsz);
    if (!sh)
        return;
    for (size_t off = 0; off < shsz; off += 16) {
        uint8_t tmp[16];
        if (read_vendor_content((off_t)(e_shoff + off), tmp) != 0) {
            printf("probe: shdr read failed at %zu\\n", off);
            goto out;
        }
        memcpy(sh + off, tmp, shsz - off < 16 ? shsz - off : 16);
    }

    memcpy(&str_off, sh + (size_t)e_shstrndx * 64 + 24, 8);
    memcpy(&str_size, sh + (size_t)e_shstrndx * 64 + 32, 8);
    if (str_size == 0 || str_size > 65536) {
        printf("probe: bad shstrtab size %llu\\n", (unsigned long long)str_size);
        goto out;
    }
    strtab = calloc(1, (size_t)str_size + 1);
    if (!strtab)
        goto out;
    for (size_t off = 0; off < str_size; off += 16) {
        uint8_t tmp[16];
        if (read_vendor_content((off_t)(str_off + off), tmp) != 0) {
            printf("probe: strtab read failed at %zu\\n", off);
            goto out;
        }
        memcpy(strtab + off, tmp, str_size - off < 16 ? str_size - off : 16);
    }

    for (unsigned i = 0; i < e_shnum; i++) {
        uint32_t nameoff;
        memcpy(&nameoff, sh + (size_t)i * 64, 4);
        if (nameoff < str_size && strcmp((char *)strtab + nameoff, "__versions") == 0) {
            memcpy(&vers_off, sh + (size_t)i * 64 + 24, 8);
            memcpy(&vers_size, sh + (size_t)i * 64 + 32, 8);
            break;
        }
    }
    if (vers_size == 0 || vers_size > 16384) {
        printf("probe: __versions not found or too large (%llu)\\n", (unsigned long long)vers_size);
        goto out;
    }
    printf("probe: __versions off=%llu size=%llu\\n",
           (unsigned long long)vers_off, (unsigned long long)vers_size);
    vers = calloc(1, (size_t)vers_size);
    if (!vers)
        goto out;
    for (size_t off = 0; off < vers_size; off += 16) {
        uint8_t tmp[16];
        if (read_vendor_content((off_t)(vers_off + off), tmp) != 0) {
            printf("probe: versions read failed at %zu\\n", off);
            goto out;
        }
        memcpy(vers + off, tmp, vers_size - off < 16 ? vers_size - off : 16);
    }
    for (size_t off = 0; off + 64 <= vers_size; off += 64) {
        char *name = (char *)vers + off + 8;
        if (strncmp(name, "module_layout", 55) == 0) {
            uint64_t crc;
            memcpy(&crc, vers + off, 8);
            printf("probe: STOCK module_layout crc=0x%016llx\\n",
                   (unsigned long long)crc);
        }
    }
out:
    free(vers); free(strtab); free(sh);
}
"""


def replace_once(path: pathlib.Path, text: str, old: str, new: str, label: str) -> str:
    if new in text:
        print(f"{path}: {label}: already patched")
        return text
    if old not in text:
        raise SystemExit(f"{path}: anchor not found for {label}")
    print(f"{path}: patched {label}")
    return text.replace(old, new, 1)


def patch_dfroot_c(path: pathlib.Path) -> None:
    text = path.read_text()
    if "selinux_enforcing" in text:
        print(f"{path}: already patched")
        return
    start = text.find("    // Disable SELinux\n")
    if start < 0:
        raise SystemExit(f"{path}: could not find '// Disable SELinux' block")
    marker = "    if (READ_ONCE(*selinux_state)) {\n"
    end = text.find(marker, start)
    if end < 0:
        raise SystemExit(f"{path}: could not find original selinux_state check")
    end += len(marker)
    text = text[:start] + NEW_SELINUX_BLOCK + text[end:]

    # Diagnostic module parameters (readable from /sys/module/dfroot/parameters/*).
    text = replace_once(
        path, text,
        "#include <linux/module.h>\n",
        "#include <linux/module.h>\n#include <linux/moduleparam.h>\n",
        "moduleparam include",
    )
    text = replace_once(
        path, text,
        "static insn_patch_t insn_patch_text;\n",
        "static insn_patch_t insn_patch_text;\n"
        "\n"
        "static int dfroot_stage = 0;\n"
        "static int dfroot_umh_ret = 0;\n"
        "static int dfroot_patch_fail = 0;\n"
        "module_param(dfroot_stage, int, 0444);\n"
        "module_param(dfroot_umh_ret, int, 0444);\n"
        "module_param(dfroot_patch_fail, int, 0444);\n",
        "module params",
    )
    text = replace_once(
        path, text,
        '    if (insn_patch_text(addrs, insns, 3))\n'
        '        pr_warn("dfroot: patch failed at %px\\n", fn);\n',
        '    if (insn_patch_text(addrs, insns, 3)) {\n'
        '        pr_warn("dfroot: patch failed at %px\\n", fn);\n'
        '        dfroot_patch_fail++;\n'
        '    }\n',
        "patch_fail counter",
    )

    # Keep the module loaded on error paths so the stage parameter survives.
    text = text.replace("        return -EINVAL;\n", "        return 0;\n")
    text = text.replace("    return -ENODEV;\n", "    return 0;\n")

    text = replace_once(
        path, text,
        "    int ret;\n\n    // UMH command to run\n",
        "    int ret;\n\n    dfroot_stage = 1;\n\n    // UMH command to run\n",
        "stage 1",
    )
    text = replace_once(
        path, text,
        "    get_addr = (kallsyms_lookup_name_t)kln_kp.addr;\n"
        "    unregister_kprobe(&kln_kp);\n",
        "    get_addr = (kallsyms_lookup_name_t)kln_kp.addr;\n"
        "    unregister_kprobe(&kln_kp);\n"
        "    dfroot_stage = 2;\n",
        "stage 2",
    )
    text = replace_once(
        path, text,
        "    if (!insn_patch_text) {\n"
        "        pr_err(\"dfroot: aarch64_insn_patch_text not found\\n\");\n"
        "        return 0;\n"
        "    }\n",
        "    if (!insn_patch_text) {\n"
        "        pr_err(\"dfroot: aarch64_insn_patch_text not found\\n\");\n"
        "        return 0;\n"
        "    }\n"
        "    dfroot_stage = 3;\n",
        "stage 3",
    )
    text = replace_once(
        path, text,
        "    // Disable SELinux.\n",
        "    dfroot_stage = 4;\n\n    // Disable SELinux.\n",
        "stage 4",
    )
    text = replace_once(
        path, text,
        "    // Oppo/OnePlus\n",
        "    dfroot_stage = 5;\n\n    // Oppo/OnePlus\n",
        "stage 5",
    )
    text = replace_once(
        path, text,
        "    // Run UMH command\n",
        "    dfroot_stage = 6;\n\n    // Run UMH command\n",
        "stage 6",
    )
    text = replace_once(
        path, text,
        '    // bypass CONFIG_STATIC_USERMODEHELPER_PATH="" overriding path to ""\n',
        '    dfroot_stage = 7;\n\n'
        '    // bypass CONFIG_STATIC_USERMODEHELPER_PATH="" overriding path to ""\n',
        "stage 7",
    )
    text = replace_once(
        path, text,
        "    ret = umh_exec(info, UMH_WAIT_EXEC);\n"
        "    pr_info(\"dfroot: usermodehelper_exec returned %d\\n\", ret);\n",
        "    ret = umh_exec(info, UMH_WAIT_EXEC);\n"
        "    dfroot_umh_ret = ret;\n"
        "    dfroot_stage = 8;\n"
        "    pr_info(\"dfroot: usermodehelper_exec returned %d\\n\", ret);\n",
        "stage 8",
    )
    text = replace_once(
        path, text,
        "    dfroot_stage = 8;\n"
        "    pr_info(\"dfroot: usermodehelper_exec returned %d\\n\", ret);\n"
        "    \n"
        "    /* intentionally fail init to unload immediately; avoids triggering\n"
        "     * mrdump module-loaded callbacks on MTK devices */\n"
        "    return 0;\n",
        "    dfroot_stage = 8;\n"
        "    pr_info(\"dfroot: usermodehelper_exec returned %d\\n\", ret);\n"
        "    \n"
        "    /* keep the module loaded so stage/umh_ret are readable for diagnostics */\n"
        "    dfroot_stage = 9;\n"
        "    return 0;\n",
        "stage 9",
    )
    path.write_text(text)
    print(f"{path}: patched 5.4 selinux + diagnostics")


def patch_exp_c(path: pathlib.Path) -> None:
    text = path.read_text()
    if "dfroot_ko_11_5_4_start" in text:
        print(f"{path}: already patched")
        return

    incbin_anchor = (
        '    "dfroot_ko_12_5_10_start:\\n.incbin \\"ko/dfroot-android12-5.10.ko\\"\\n'
        'dfroot_ko_12_5_10_end:\\n"\n'
    )
    text = replace_once(path, text, incbin_anchor, incbin_anchor + KO_INCBIN, "android12-5.10 incbin")

    extern_anchor = "extern char dfroot_ko_12_5_10_start[], dfroot_ko_12_5_10_end[];\n"
    text = replace_once(
        path, text, extern_anchor,
        extern_anchor + "extern char dfroot_ko_11_5_4_start[], dfroot_ko_11_5_4_end[];\n",
        "android12-5.10 extern",
    )

    row_anchor = "        {12, 5, 10, dfroot_ko_12_5_10_start, dfroot_ko_12_5_10_end},\n"
    text = replace_once(
        path, text, row_anchor,
        row_anchor + "        {11, 5, 4, dfroot_ko_11_5_4_start, dfroot_ko_11_5_4_end},\n",
        "android12-5.10 table row",
    )

    if "/dev/dfexec_eacces" not in text:
        lines = text.splitlines(keepends=True)
        out = []
        inserted = False
        extra = [
            '        { "/dev/dfexec_eacces", "execve insmod failed: EACCES", -1 },\n',
            '        { "/dev/dfexec_enoent", "execve insmod failed: ENOENT", -1 },\n',
            '        { "/dev/dfexec_other", "execve insmod failed: other errno", -1 },\n',
        ]
        for ln in lines:
            out.append(ln)
            if '"/dev/df",' in ln and 'libc++: loading custom module' in ln:
                out.extend(extra)
                inserted = True
        if not inserted:
            raise SystemExit(f"{path}: marker anchor not found")
        text = "".join(out)

    # Pick a vendor library that is big enough to hold the 5.4 module.
    # On the A73, libstagefrighthw.so is only 0x5e80 bytes, so patching
    # 208416 bytes into it fails at EOF.
    if "min_size = 220 * 1024" not in text:
        text = replace_once(
            path, text,
            '#include <arpa/inet.h>\n',
            '#include <arpa/inet.h>\n#include <dirent.h>\n',
            "dirent include",
        )
        start = text.find("static const char *detect_ko_target(void) {")
        end = text.find("static int hex_to_bytes(", start)
        if start < 0 or end < 0:
            raise SystemExit(f"{path}: detect_ko_target anchors not found")
        new_func = (
            "static const char *detect_ko_target(void) {\n"
            "    static char selected[256];\n"
            "    static const char *const candidates[] = {\n"
            "        \"/vendor/lib/modules/5.4-gki/icnss2.ko\",\n"
            "        \"/vendor/lib/modules/5.4-gki/qcedev-mod.ko\",\n"
            "        \"/vendor/lib/modules/5.4-gki/qseecom-mod.ko\",\n"
            "    };\n"
            "    const off_t min_size = 220 * 1024;\n"
            "    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {\n"
            "        struct stat st;\n"
            "        if (stat(candidates[i], &st) == 0 && S_ISREG(st.st_mode) &&\n"
            "            st.st_size >= min_size) {\n"
            "            strncpy(selected, candidates[i], sizeof(selected) - 1);\n"
            "            return selected;\n"
            "        }\n"
            "    }\n"
            "    static const char *const dirs[] = {\n"
            "        \"/vendor/lib/modules/5.4-gki\", \"/vendor/lib/modules\",\n"
            "    };\n"
            "    for (size_t d = 0; d < sizeof(dirs) / sizeof(dirs[0]); d++) {\n"
            "        DIR *dir = opendir(dirs[d]);\n"
            "        if (!dir)\n"
            "            continue;\n"
            "        struct dirent *de;\n"
            "        while ((de = readdir(dir)) != NULL) {\n"
            "            if (de->d_name[0] == '.')\n"
            "                continue;\n"
            "            char path2[256];\n"
            "            snprintf(path2, sizeof(path2), \"%s/%s\", dirs[d], de->d_name);\n"
            "            struct stat st;\n"
            "            if (stat(path2, &st) != 0 || !S_ISREG(st.st_mode))\n"
            "                continue;\n"
            "            if (st.st_size < min_size || st.st_size > 4 * 1024 * 1024)\n"
            "                continue;\n"
            "            closedir(dir);\n"
            "            strncpy(selected, path2, sizeof(selected) - 1);\n"
            "            return selected;\n"
            "        }\n"
            "        closedir(dir);\n"
            "    }\n"
            "    return candidates[0];\n"
            "}\n\n"
        )
        text = text[:start] + new_func + text[end:]
        text = replace_once(
            path, text,
            '    size_t len;\n    char *buf = pad16(ko->start, (size_t)(ko->end - ko->start), &len);\n'
            '    if (!buf) { printf("patch: %s - pad16 alloc failed\\n", libcxx_ko_target); return -1; }\n'
            '    printf("patch: %s <- dfroot.ko (%zu bytes)\\n", libcxx_ko_target, len);\n',
            '    size_t len;\n    char *buf = pad16(ko->start, (size_t)(ko->end - ko->start), &len);\n'
            '    if (!buf) { printf("patch: %s - pad16 alloc failed\\n", libcxx_ko_target); return -1; }\n'
            '    struct stat tst;\n'
            '    if (stat(libcxx_ko_target, &tst) == 0 && tst.st_size < (off_t)len) {\n'
            '        printf("patch: target %s is too small\\n", libcxx_ko_target);\n'
            '        free(buf);\n'
            '        return -1;\n'
            '    }\n'
            '    printf("patch: %s <- dfroot.ko (%zu bytes)\\n", libcxx_ko_target, len);\n',
            "target size check",
        )

    if "probe: STOCK module_layout" not in text:
        probe_anchor = "static int patch_ko(void) {\n"
        text = replace_once(
            path, text, probe_anchor,
            PROBE_C + "\n" + probe_anchor,
            "module version probe",
        )
        exploit_anchor = "    if (patch_helper()) goto done;\n"
        text = replace_once(
            path, text, exploit_anchor,
            exploit_anchor + "    probe_module_versions(libcxx_ko_target);\n",
            "module probe call",
        )
    text = text.replace('"/dev/df"', '"/dev/df2"')
    path.write_text(text)


def patch_cmake(path: pathlib.Path) -> None:
    text = path.read_text()
    if "dfroot-android11-5.4.ko" in text:
        print(f"{path}: already patched")
        return
    anchor = "set(KO_FILES\n"
    text = replace_once(
        path, text, anchor,
        anchor + '    "${JNI_DIR}/ko/dfroot-android11-5.4.ko"\n',
        "KO_FILES",
    )
    path.write_text(text)


def patch_libcxx_asm(path: pathlib.Path) -> None:
    text = path.read_text()
    if "dfmod_ok" in text:
        print(f"{path}: already patched")
        return

    start = text.find("    // ── grandchild: insmod the KO as vendor_modprobe")
    end = text.find("myexit:", start)
    if start < 0 or end < 0:
        raise SystemExit(f"{path}: grandchild/myexit anchors not found")

    new_block = "\n".join([
        "    // Directly load the module from init context with finit_module.",
        "    mov     x0, -100",
        "    adr     x1, ko_target",
        "    mov     x2, xzr",
        "    mov     x3, xzr",
        "    mov     x8, #SYS_openat",
        "    svc     0",
        "    tbnz    w0, #31, dfmod_open_fail",
        "",
        "    adr     x1, empty_str",
        "    mov     x2, xzr",
        "    mov     x8, #SYS_finit_module",
        "    svc     0",
        "",
        "    adr     x1, dfmod_other_str",
        "    cbz     w0, dfmod_mk_ok",
        "    cmn     w0, #19",
        "    b.eq    dfmod_mk_ok",
        "    cmn     w0, #1",
        "    b.eq    dfmod_mk_selinux",
        "    cmn     w0, #13",
        "    b.eq    dfmod_mk_selinux",
        "    cmn     w0, #22",
        "    b.eq    dfmod_mk_invalid",
        "    cmn     w0, #8",
        "    b.eq    dfmod_mk_invalid",
        "    b       dfmod_mk_create",
        "dfmod_mk_ok:",
        "    adr     x1, dfmod_ok_str",
        "    b       dfmod_mk_create",
        "dfmod_mk_selinux:",
        "    adr     x1, dfmod_selinux_str",
        "    b       dfmod_mk_create",
        "dfmod_mk_invalid:",
        "    adr     x1, dfmod_invalid_str",
        "    b       dfmod_mk_create",
        "dfmod_open_fail:",
        "    adr     x1, dfmod_openfail_str",
        "dfmod_mk_create:",
        "    mov     x0, -100",
        "    movl    x2, (O_CREAT|O_EXCL|O_CLOEXEC)",
        "    mov     x3, xzr",
        "    mov     x8, #SYS_openat",
        "    svc     0",
        "    b       myexit",
        "",
    ])
    text = text[:start] + new_block + text[end:]

    old_data = (
        "mutex_file:\n"
        "    .asciz \"/dev/df\"\n"
        "selinux_ctx:\n"
        "    .asciz \"u:r:vendor_modprobe:s0\"\n"
        "selinux_ctx_end:\n"
        "attr_exec:\n"
        "    .asciz \"/proc/self/attr/exec\"\n"
        "exe_path:\n"
        "    .asciz \"/vendor/bin/insmod\"\n"
        "ko_target:\n"
    )
    new_data_head = (
        "mutex_file:\n"
        "    .asciz \"/dev/df\"\n"
        "ko_target:\n"
    )
    text = replace_once(path, text, old_data, new_data_head, "drop unused strings")

    data_anchor = (
        "libcxx_ko_target_off:\n"
        "    .int ko_target - libcxx_data\n"
        "\n"
        "    .align 4\n"
        "\n"
        "libcxx_start:\n"
    )
    data_new = (
        "libcxx_ko_target_off:\n"
        "    .int ko_target - libcxx_data\n"
        "\n"
        "empty_str:\n"
        "    .asciz \"\"\n"
        "dfmod_ok_str:\n"
        "    .asciz \"/dev/dfmod_ok\"\n"
        "dfmod_selinux_str:\n"
        "    .asciz \"/dev/dfmod_selinux\"\n"
        "dfmod_invalid_str:\n"
        "    .asciz \"/dev/dfmod_invalid\"\n"
        "dfmod_other_str:\n"
        "    .asciz \"/dev/dfmod_other\"\n"
        "dfmod_openfail_str:\n"
        "    .asciz \"/dev/dfmod_openfail\"\n"
        "\n"
        "    .align 4\n"
        "\n"
        "libcxx_start:\n"
    )
    text = replace_once(path, text, data_anchor, data_new, "finit markers")
    path.write_text(text)


def patch_libcxx_execmark(path: pathlib.Path) -> None:
    text = path.read_text()
    if "dfinsmod_log_str" in text:
        print(f"{path}: already patched")
        return

    if '.asciz "/dev/df"\n' in text:
        text = text.replace('.asciz "/dev/df"\n', '.asciz "/dev/df2"\n', 1)

    exec_anchor = '    // execve("/vendor/bin/insmod"'
    if exec_anchor not in text:
        raise SystemExit(f"{path}: execve anchor not found")
    redirect_code = (
        "\n"
        "    // Redirect insmod stderr to /dev/dfinsmod.log\n"
        "    mov     x0, -100\n"
        "    adr     x1, dfinsmod_log_str\n"
        "    movl    x2, (O_CREAT|O_WRONLY|O_TRUNC)\n"
        "    mov     x3, #438\n"
        "    mov     x8, #SYS_openat\n"
        "    svc     0\n"
        "    tbnz    w0, #31, dfinsmod_redir_done\n"
        "    mov     w1, #STDERR_FILENO\n"
        "    mov     x2, xzr\n"
        "    mov     x8, #SYS_dup3\n"
        "    svc     0\n"
        "dfinsmod_redir_done:\n"
    )
    text = replace_once(path, text, exec_anchor, redirect_code + exec_anchor, "insmod stderr redirect")

    data_anchor = (
        "libcxx_ko_target_off:\n"
        "    .int ko_target - libcxx_data\n"
        "\n"
        "    .align 4\n"
        "\n"
        "libcxx_start:\n"
    )
    data_new = (
        "libcxx_ko_target_off:\n"
        "    .int ko_target - libcxx_data\n"
        "\n"
        "dfinsmod_log_str:\n"
        "    .asciz \"/dev/dfinsmod.log\"\n"
        "\n"
        "    .align 4\n"
        "\n"
        "libcxx_start:\n"
    )
    text = replace_once(path, text, data_anchor, data_new, "insmod log path")
    path.write_text(text)


def patch_bootstrap(path: pathlib.Path) -> None:
    text = path.read_text()

    # Ensure /data/adb and /data/adb/modules exist early so disable_modules()
    # and ksud late-load staging do not fail on a fresh device.
    main_anchor = "int main(void)\n{\n"
    early_mkdir = (
        '    system("PATH=/system/bin:/vendor/bin; '
        'umask 0; mkdir -p /data/adb/modules && '
        'chmod 0755 /data/adb /data/adb/modules 2>/dev/null");\n'
    )
    if "mkdir -p /data/adb/modules" not in text and main_anchor in text:
        text = replace_once(
            path, text, main_anchor, main_anchor + early_mkdir,
            "early mkdir /data/adb/modules"
        )

    # DFRoot v4.7 disable_modules() returns -1 when /data/adb/modules is absent.
    # Treat ENOENT as success (nothing to disable).
    if 'opendir("/data/adb/modules")' in text and "ENOENT" not in text:
        pat = re.compile(
            r'opendir\("/data/adb/modules"\);\s*if\s*\(!\s*(\w+)\s*\)\s*(?:\{\s*)?return\s+-1;(?:\s*\})?'
        )
        m = pat.search(text)
        if m:
            var = m.group(1)
            old = m.group(0)
            if "{" in old:
                new = (
                    'opendir("/data/adb/modules");\n'
                    f'    if (!{var}) {{\n'
                    '        return errno == ENOENT ? 0 : -1;\n'
                    '    }'
                )
            else:
                new = (
                    'opendir("/data/adb/modules");\n'
                    f'    if (!{var}) return errno == ENOENT ? 0 : -1;'
                )
            text = text.replace(old, new, 1)
            path.write_text(text)
            print(f"{path}: patched disable_modules ENOENT fallback")

    if "--kmi" in text:
        print(f"{path}: already patched")
        return

    text = replace_once(path, text, main_anchor, KSUD_STAGE_HELPER + main_anchor, "stage helper")
    text = replace_once(
        path, text, main_anchor,
        main_anchor + "    char ksud_cmd[512];\n" + (
            '    system("PATH=/system/bin:/vendor/bin; umask 0; '
            'cat /sys/fs/pstore/* > /data/local/tmp/pstore-dump.txt 2>&1; '
            'ls -la /sys/fs/pstore > /data/local/tmp/pstore-list.txt 2>&1; sync");\n'
            '    if (access("/data/local/tmp/skip-ksud", F_OK) == 0) {\n'
            '        return 0;\n'
            '    }\n'
        ),
        "ksud_cmd decl + pstore-only skip",
    )

    old_call = (
        '    if (run_ctx(NULL, (char *[]){ KSUD_STAGE, "late-load", '
        '"--package-name", su_manager, NULL }) == 0) {\n'
    )
    new_call = (
        '    stage_ksud_for_late_load();\n'
        '    snprintf(ksud_cmd, sizeof(ksud_cmd), '
        '"exec %s late-load --package-name \'%s\' --kmi android11-5.4 '
        '>/data/local/tmp/ksud.log 2>&1", KSUD_STAGE, su_manager);\n'
        '    system("PATH=/system/bin:/vendor/bin; umask 0; '
        'cat /sys/fs/pstore/* > /data/local/tmp/pstore-dump.txt 2>&1; '
        'ls -la /sys/fs/pstore > /data/local/tmp/pstore-list.txt 2>&1; '
        'rm -f /data/local/tmp/live-dmesg-stream.txt /data/local/tmp/live-logcat-stream.txt /data/local/tmp/live-kmsg.txt; '
        'touch /data/local/tmp/live-logcat-stream.txt /data/local/tmp/live-dmesg-stream.txt /data/local/tmp/live-kmsg.txt; '
        'chmod 666 /data/local/tmp/live-logcat-stream.txt /data/local/tmp/live-dmesg-stream.txt /data/local/tmp/live-kmsg.txt /data/local/tmp/pstore-dump.txt /data/local/tmp/pstore-list.txt 2>/dev/null; '
        'logcat -c; '
        'cat /dev/kmsg > /data/local/tmp/live-kmsg.txt & '
        'logcat -b all -f /data/local/tmp/live-logcat-stream.txt & '
        'dmesg -w > /data/local/tmp/live-dmesg-stream.txt 2>&1 & '
        '( i=0; while [ $i -lt 300 ]; do sync; i=$((i+1)); sleep 0.2; done ) &");\n'
        '    if (run_ctx(NULL, (char *[]){ "/system/bin/sh", "-c", ksud_cmd, NULL }) == 0) {\n'
    )
    text = replace_once(path, text, old_call, new_call, "late-load argv")
    else_anchor = (
        '    } else {\n'
        '        touch("/dev/dfme2");\n'
        '    }\n'
    )
    dump_call = (
        '    system("PATH=/system/bin:/vendor/bin; '
        'dmesg > /data/local/tmp/dmesg.txt 2>&1; '
        'cat /proc/kallsyms > /data/local/tmp/kallsyms.txt 2>&1");\n'
    )
    text = replace_once(path, text, else_anchor, else_anchor + dump_call, "capture dmesg/kallsyms")
    path.write_text(text)


def patch_exploit_runner(path: pathlib.Path) -> None:
    text = path.read_text()
    if 'new File(ctx.getApplicationInfo().nativeLibraryDir, "libksud.so")' in text:
        print(f"{path}: already patched")
        return
    old = '        stageBin(ctx, new File(app.nativeLibraryDir, "libksud.so"), "ksud"); // stage for a predictable path\n'
    new = '        stageBin(ctx, new File(ctx.getApplicationInfo().nativeLibraryDir, "libksud.so"), "ksud"); // stage custom ksud bundled with DFRoot\n'
    text = replace_once(path, text, old, new, "ksud source")
    path.write_text(text)


def patch_java_markers(root: pathlib.Path) -> None:
    java_dir = root / "app" / "src" / "main" / "java" / "df" / "root"
    for p in java_dir.glob("*.java"):
        text = p.read_text()
        new = text.replace('"/dev/df"', '"/dev/df2"')
        if new != text:
            p.write_text(new)
            print(f"{p}: marker -> /dev/df2")


def patch_gradle(path: pathlib.Path) -> None:
    text = path.read_text()
    if "ndkVersion" in text:
        print(f"{path}: already patched")
        return
    anchor = "    compileSdk = 37\n"
    text = replace_once(path, text, anchor, anchor + '    ndkVersion = "29.0.14206865"\n', "ndkVersion")
    path.write_text(text)


def patch_gradle_repos(path: pathlib.Path) -> None:
    text = path.read_text()
    if "maven.aliyun.com" in text:
        print(f"{path}: mirror already patched")
        return
    old = """pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}"""
    new = """pluginManagement {
    repositories {
        google()
        maven { url = uri("https://maven.aliyun.com/repository/public") }
        maven { url = uri("https://maven.aliyun.com/repository/gradle-plugin") }
        maven { url = uri("https://repo1.maven.org/maven2") }
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        maven { url = uri("https://maven.aliyun.com/repository/public") }
        maven { url = uri("https://repo1.maven.org/maven2") }
        mavenCentral()
    }
}"""
    text = replace_once(path, text, old, new, "Gradle Maven mirrors")
    path.write_text(text)


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: patch_dfroot_a73.py <DFRoot-source-root>")
    root = pathlib.Path(sys.argv[1])
    if not (root / "lkm" / "dfroot.c").is_file():
        raise SystemExit(f"{root}: not a DFRoot source tree")

    patch_dfroot_c(root / "lkm" / "dfroot.c")
    patch_exp_c(root / "app" / "src" / "main" / "jni" / "exp.c")
    patch_libcxx_execmark(root / "app" / "src" / "main" / "jni" / "libcxx.S")
    patch_libcxx_asm(root / "app" / "src" / "main" / "jni" / "libcxx.S")
    patch_cmake(root / "app" / "src" / "main" / "jni" / "CMakeLists.txt")
    patch_bootstrap(root / "app" / "src" / "main" / "jni" / "bootstrap.c")
    patch_exploit_runner(
        root / "app" / "src" / "main" / "java" / "df" / "root" / "ExploitRunner.java"
    )
    patch_java_markers(root)
    patch_gradle(root / "app" / "build.gradle.kts")
    patch_gradle_repos(root / "settings.gradle.kts")


if __name__ == "__main__":
    main()
