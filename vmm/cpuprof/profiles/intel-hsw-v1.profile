# uno-vmm CPU profile (docs/SNAPSHOT_CPU_PROFILE.md; format: the docstring of cpuprof/gen.py).
# intel-hsw-v1: Intel servers from Haswell-EP (Xeon E5 v3) on: the reference hosts
# (E5-1650 v3 Haswell-EP, E5-2640 v4 Broadwell-EP) and every newer Xeon. As
# intel-bdw-v1 without the three features Broadwell added - ADX (CPUID 0x7.0 EBX bit 19), SMAP (bit 20)
# and PREFETCHW (0x80000001 ECX bit 8) -, signature of a Haswell-EP (family 6, model 0x3f, stepping 2)
# and its cache shapes. Without SMAP the guest kernel runs without supervisor-mode access prevention.
# Never change this file: a change is a new version (intel-hsw-v2) next to this one.
name        intel-hsw-v1
version     1
host_vendor GenuineIntel
brand       Uno vCPU intel-hsw-v1
xcr0        0x3
xsave_size  576
#     component offset size   (standard, not compacted; 0 = x87, 1 = SSE)
xsave 0 0   160
xsave 1 160 256
#     leaf       sub eax        ebx        ecx        edx
cpuid 0x00000000 0   0x00000016 0x756e6547 0x6c65746e 0x49656e69
cpuid 0x00000001 0   0x000306f2 0x00000800 0x46d82203 0x0f8bf3ff
cpuid 0x00000002 0   0x76036301 0x00f0b5ff 0x00000000 0x00c10000
cpuid 0x00000004 0   0x00000121 0x01c0003f 0x0000003f 0x00000000
cpuid 0x00000004 1   0x00000122 0x01c0003f 0x0000003f 0x00000000
cpuid 0x00000004 2   0x00000143 0x01c0003f 0x000001ff 0x00000000
cpuid 0x00000004 3   0x00000163 0x04c0003f 0x00002fff 0x00000006
cpuid 0x00000007 0   0x00000000 0x00000081 0x00000000 0x00000000
cpuid 0x0000000d 0   0x00000003 0x00000240 0x00000240 0x00000000
cpuid 0x80000000 0   0x80000008 0x00000000 0x00000000 0x00000000
cpuid 0x80000001 0   0x00000000 0x00000000 0x00000021 0x24100800
cpuid 0x80000006 0   0x00000000 0x00000000 0x01006040 0x00000000
cpuid 0x80000008 0   0x00003028 0x00000000 0x00000000 0x00000000
#   index value               access   (ro: writes #GP; wi: writes ignored)
msr 0x17  0x0                 ro       # IA32_PLATFORM_ID
msr 0x8b  0xffffffff00000000  wi       # IA32_BIOS_SIGN_ID: microcode "newest", no errata work-arounds
msr 0x1a0 0x1801              wi       # IA32_MISC_ENABLE: fast strings, no BTS / PEBS
