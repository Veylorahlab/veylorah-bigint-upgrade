"""Cross-check the instruction model against native x86-64 and a secret-input control."""
import pathlib
import subprocess
import sys
import tempfile

model = pathlib.Path(__file__).with_name("movmskps.binsec").read_text()
with tempfile.TemporaryDirectory() as work:
    root = pathlib.Path(work)
    # Run every sign mask with mixed payload bits, including zeros and all ones.
    rows = []
    for m in range(16):
        for low in (0, 0x7fffffff, 0x12345678):
            lanes = [((m >> i & 1) << 31) | ((low ^ (i * 0x11111111)) & 0x7fffffff)
                     for i in range(4)]
            rows.append(".long " + ",".join(map(str, lanes)) + f"\n.quad {m}")
    # LAHF records SF, ZF, AF, PF and CF. SETO records OF without changing flags.
    # Each checked flag takes both values across these three additions.
    flags = []
    for a, b, ah, overflow in [(128, 128, 0x47, 1), (127, 1, 0x92, 1), (0, 1, 0x02, 0)]:
        flags.append(f"""
    mov ${a}, %dl
    add ${b}, %dl
    movmskps %xmm0, %eax
    seto %dl
    lahf
    cmp ${ah}, %ah
    jne bad
    cmp ${overflow}, %dl
    jne bad
""")
    asm = """
.text
.global _start,ok,bad,finish,secret_probe
_start:
    movdqu cases(%rip), %xmm0
""" + "".join(flags) + """
    lea cases(%rip), %rdi
    mov $48, %ecx
again:
    movdqu (%rdi), %xmm0
    mov $-1, %rax
    movmskps %xmm0, %eax
    cmp 16(%rdi), %rax
    jne bad
    add $24, %rdi
    dec %ecx
    jne again
ok:
    xor %edi, %edi
    jmp finish
bad:
    mov $1, %edi
finish:
    mov $60, %eax
    syscall
secret_probe:
    movmskps %xmm0, %eax
    test %eax, %eax
    jne bad
    jmp ok
.section .rodata
cases:
""" + "\n".join(rows) + "\n"
    (root / "probe.S").write_text(asm)
    subprocess.run(["cc", "-nostdlib", "-no-pie", "probe.S", "-o", "probe"], cwd=root, check=True)
    subprocess.run(["./probe"], cwd=root, check=True)
    if "--native-only" in sys.argv:
        sys.exit(0)

    def check(script, expected):
        (root / "case.ini").write_text(model + "\n" + script)
        result = subprocess.run(["binsec", "-sse", "-checkct", "-sse-depth", "10000",
                                 "-sse-timeout", "60", "-sse-script", "case.ini", "probe"],
                                cwd=root, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        # Do not publish counterexample values from the intentional negative control.
        if result.returncode or not all(token in result.stdout for token in expected):
            print("\n".join(line for line in result.stdout.splitlines()
                            if any(k in line.lower() for k in ("fatal", "error", "status", "warning"))))
            raise SystemExit("BINSEC instruction model regression failed")

    check('load sections .text, .rodata from file\nstarting from <_start>\n'
          'reach <ok> then print ascii "AllMasksPassed"\nat <bad> assert false\nhalt at <finish>\nexplore all\n',
          ["AllMasksPassed", "Program status is : secure"])
    check('load sections .text from file\nstarting from <secret_probe> with\n'
          'xmm0 := secret\nend\nhalt at <ok>\nhalt at <bad>\nexplore all\n',
          ["Program status is : insecure"])
