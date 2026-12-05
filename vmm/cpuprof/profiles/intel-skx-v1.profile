# uno-vmm CPU profile (docs/SNAPSHOT_CPU_PROFILE.md; format: cpuprof/gen.py).
# intel-skx-v1: Intel servers from Skylake-SP (Xeon Scalable 1st gen) on. As intel-bdw-v1 plus
# CLFLUSHOPT, signature of a Skylake-SP (family 6, model 0x55, stepping 4) and its cache shapes. The
# Broadwell reference host does NOT cover it: a VM or a snapshot on this profile is refused there
# (CPU_PROFILE_UNSUPPORTED: CPUID 0x7.0 EBX bit 23). AVX / AVX-512 need a seL4 kernel that saves them
# (XSAVE feature set > 0x3): a later version. Never change this file: a change is a new version.
name        intel-skx-v1
version     1
host_vendor GenuineIntel
brand       Uno vCPU intel-skx-v1
xcr0        0x3
xsave_size  576
xsave 0 0   160
xsave 1 160 256
#     leaf       sub eax        ebx        ecx        edx
cpuid 0x00000000 0   0x00000016 0x756e6547 0x6c65746e 0x49656e69
cpuid 0x00000001 0   0x00050654 0x00000800 0x46d82203 0x0f8bf3ff
cpuid 0x00000002 0   0x00feff01 0x000000f0 0x00000000 0x00000000
cpuid 0x00000004 0   0x00000121 0x01c0003f 0x0000003f 0x00000000
cpuid 0x00000004 1   0x00000122 0x01c0003f 0x0000003f 0x00000000
cpuid 0x00000004 2   0x00000143 0x03c0003f 0x000003ff 0x00000000
cpuid 0x00000004 3   0x00000163 0x0280003f 0x00007fff 0x00000004
cpuid 0x00000007 0   0x00000000 0x00980081 0x00000000 0x00000000
cpuid 0x0000000d 0   0x00000003 0x00000240 0x00000240 0x00000000
cpuid 0x80000000 0   0x80000008 0x00000000 0x00000000 0x00000000
cpuid 0x80000001 0   0x00000000 0x00000000 0x00000121 0x24100800
cpuid 0x80000006 0   0x00000000 0x00000000 0x04008040 0x00000000
cpuid 0x80000008 0   0x00003028 0x00000000 0x00000000 0x00000000
msr 0x17  0x0                 ro       # IA32_PLATFORM_ID
msr 0x8b  0xffffffff00000000  wi       # IA32_BIOS_SIGN_ID
msr 0x1a0 0x1801              wi       # IA32_MISC_ENABLE
