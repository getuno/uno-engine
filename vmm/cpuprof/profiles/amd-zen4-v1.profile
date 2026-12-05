# uno-vmm CPU profile (docs/SNAPSHOT_CPU_PROFILE.md; format: cpuprof/gen.py).
# amd-zen4-v1: AMD hosts with SVM, the common part of EPYC 9354 (Zen 4) and Ryzen 7950X / 9950X
# (Zen 4 / Zen 5); also covered by QEMU TCG -cpu EPYC (the S1 stand). What the guest sees is still the
# libvmm virtual CPU of the SVM backend: vendor string "GenuineIntel", the libvmm signature 0x00050054,
# no self-snoop, no VME (QEMU TCG has none) - exactly what S1 / V5a guests saw before profiles, now fixed
# instead of partly the host's (cache leaves, address sizes, XSAVE sizes). A guest that sees
# "AuthenticAMD" family 0x19 needs AMD MSRs in the VMM: a later version (amd-zen4-v2). Cache leaves
# describe a Zen 4 core (32 KiB L1, 1 MiB L2, 32 MiB L3) in the Intel leaf 4 format the guest reads.
# Never change this file: a change is a new version.
name        amd-zen4-v1
version     1
host_vendor AuthenticAMD
brand       Uno vCPU amd-zen4-v1
xcr0        0x3
xsave_size  576
xsave 0 0   160
xsave 1 160 256
#     leaf       sub eax        ebx        ecx        edx
cpuid 0x00000000 0   0x00000016 0x756e6547 0x6c65746e 0x49656e69
cpuid 0x00000001 0   0x00050054 0x00000800 0x46d82203 0x078bf3fd
cpuid 0x00000002 0   0x00feff01 0x000000f0 0x00000000 0x00000000
cpuid 0x00000004 0   0x00000121 0x01c0003f 0x0000003f 0x00000000
cpuid 0x00000004 1   0x00000122 0x01c0003f 0x0000003f 0x00000000
cpuid 0x00000004 2   0x00000143 0x01c0003f 0x000007ff 0x00000002
cpuid 0x00000004 3   0x00000163 0x03c0003f 0x00007fff 0x00000000
cpuid 0x00000007 0   0x00000000 0x00980081 0x00000000 0x00000000
cpuid 0x0000000d 0   0x00000003 0x00000240 0x00000240 0x00000000
cpuid 0x80000000 0   0x80000008 0x00000000 0x00000000 0x00000000
cpuid 0x80000001 0   0x00000000 0x00000000 0x00000121 0x24100800
cpuid 0x80000006 0   0x00000000 0x00000000 0x04006040 0x00000000
cpuid 0x80000008 0   0x00003028 0x00000000 0x00000000 0x00000000
msr 0x17  0x0                 ro       # IA32_PLATFORM_ID (the SVM VMM answered 0 before profiles)
