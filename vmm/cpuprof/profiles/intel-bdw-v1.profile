# uno-vmm CPU profile (docs/SNAPSHOT_CPU_PROFILE.md; format: the docstring of cpuprof/gen.py).
# intel-bdw-v1: Intel servers from Broadwell-EP (Xeon E5 v4) on: the reference host (E5-2640 v4)
# and every newer Xeon. The guest sees the libvmm x86-64-v2 virtual CPU (no AVX: the seL4 kernel saves
# x87 + SSE only), signature of a Broadwell-EP (family 6, model 0x4f, stepping 1), no CLFLUSHOPT
# (Broadwell has none), 40 physical address bits. Never change this file: a change is a new version
# (intel-bdw-v2) next to this one, snapshots taken on v1 keep needing v1.
name        intel-bdw-v1
version     1
host_vendor GenuineIntel
brand       Uno vCPU intel-bdw-v1
xcr0        0x3
xsave_size  576
#     component offset size   (standard, not compacted; 0 = x87, 1 = SSE)
xsave 0 0   160
xsave 1 160 256
#     leaf       sub eax        ebx        ecx        edx
cpuid 0x00000000 0   0x00000016 0x756e6547 0x6c65746e 0x49656e69
cpuid 0x00000001 0   0x000406f1 0x00000800 0x46d82203 0x0f8bf3ff
cpuid 0x00000002 0   0x76036301 0x00f0b5ff 0x00000000 0x00c30000
cpuid 0x00000004 0   0x00000121 0x01c0003f 0x0000003f 0x00000000
cpuid 0x00000004 1   0x00000122 0x01c0003f 0x0000003f 0x00000000
cpuid 0x00000004 2   0x00000143 0x01c0003f 0x000001ff 0x00000000
cpuid 0x00000004 3   0x00000163 0x04c0003f 0x00004fff 0x00000006
cpuid 0x00000007 0   0x00000000 0x00180081 0x00000000 0x00000000
cpuid 0x0000000d 0   0x00000003 0x00000240 0x00000240 0x00000000
cpuid 0x80000000 0   0x80000008 0x00000000 0x00000000 0x00000000
cpuid 0x80000001 0   0x00000000 0x00000000 0x00000121 0x24100800
cpuid 0x80000006 0   0x00000000 0x00000000 0x01006040 0x00000000
cpuid 0x80000008 0   0x00003028 0x00000000 0x00000000 0x00000000
#   index value               access   (ro: writes #GP; wi: writes ignored)
msr 0x17  0x0                 ro       # IA32_PLATFORM_ID
msr 0x8b  0xffffffff00000000  wi       # IA32_BIOS_SIGN_ID: microcode "newest", no errata work-arounds
msr 0x1a0 0x1801              wi       # IA32_MISC_ENABLE: fast strings, no BTS / PEBS
