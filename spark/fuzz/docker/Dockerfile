# Deep fuzzing on a machine without clang's fuzzer runtime: the uno-vmm stand image plus
# compiler-rt (libclang_rt.fuzzer, the address sanitizer) and llvm-cov. The Rust toolchain is
# the host's, mounted (~/.cargo, ~/.rustup); netlog/fuzz/run.sh runs itself in it.
FROM uno-vmm-stand:1
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
        libclang-rt-18-dev llvm-18 \
    && rm -rf /var/lib/apt/lists/*
