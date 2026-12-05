# frozen_string_literal: true

require "open3"
require "tmpdir"

# Compiles a KNOWN-vulnerable binary: unbounded copy without canary,
# crashes (SIGSEGV) when stdin carries a long input. Same pattern as the
# core suite's binary builder.
module ProfilerBinaryBuilder
  module_function

  def vulnerable(dir = Dir.mktmpdir("augure_fuzz"))
    src = File.join(dir, "vuln_input.c")
    File.write(src, <<~C)
      #include <string.h>
      #include <unistd.h>
      __attribute__((noinline)) int vuln_copy(const char *src) {
        char small[8];
        strcpy(small, src); /* the write-up classic: unbounded, counter in libc */
        return small[0];
      }
      int main(void) {
        char big[512];
        ssize_t n = read(0, big, sizeof(big) - 1);
        if (n < 16) return 1;
        big[n] = 0;
        return vuln_copy(big);
      }
    C
    bin = File.join(dir, "vuln_input")
    _out, err, status = Open3.capture3("gcc", src, "-o", bin, "-fno-stack-protector", "-z", "execstack", "-O0")
    raise "build failed: #{err}" unless status.success?

    bin
  end

  # A binary whose .text carries the callme challenge's gadget bytes
  # (pop rsi ; pop r15 ; ret): the pattern the plain pop_rsi scan cannot
  # see. The overlapping pop rdi (5f c3) must survive as its own fact.
  def pop_rsi_r15(dir = Dir.mktmpdir("augure_gad"))
    src = File.join(dir, "gadget.c")
    File.write(src, <<~C)
      __attribute__((noinline, used)) void the_gadget(void) {
        __asm__ volatile(".byte 0x5e,0x41,0x5f,0xc3");
      }
      int main(void) { return 0; }
    C
    bin = File.join(dir, "gadget_bin")
    _out, err, status = Open3.capture3("gcc", src, "-o", bin, "-fno-stack-protector", "-no-pie", "-O0")
    raise "build failed: #{err}" unless status.success?

    bin
  end

  # A binary whose .text carries the three-register popper bytes
  # (pop rdi ; pop rsi ; pop rdx ; ret): the three-register popper the
  # chain needs to load rdi/rsi/rdx per stage.
  def pop_rdi_rsi_rdx(dir = Dir.mktmpdir("augure_pop3"))
    src = File.join(dir, "gadget.c")
    File.write(src, <<~C)
      __attribute__((noinline, used)) void the_gadget(void) {
        __asm__ volatile(".byte 0x5f,0x5e,0x5a,0xc3");
      }
      int main(void) { return 0; }
    C
    bin = File.join(dir, "gadget_bin")
    _out, err, status = Open3.capture3("gcc", src, "-o", bin, "-fno-stack-protector", "-no-pie", "-O0")
    raise "build failed: #{err}" unless status.success?

    bin
  end

  # A binary whose .text carries the srop gadget bytes (mov rax, 15 ;
  # syscall): the sigreturn pivot. NO ret after the syscall - the frame
  # carries the next rip.
  def sigreturn(dir = Dir.mktmpdir("augure_srop"))
    src = File.join(dir, "gadget.c")
    File.write(src, <<~C)
      __attribute__((noinline, used)) void the_gadget(void) {
        __asm__ volatile(".byte 0x48,0xc7,0xc0,0x0f,0x00,0x00,0x00,0x0f,0x05");
      }
      int main(void) { return 0; }
    C
    bin = File.join(dir, "gadget_bin")
    _out, err, status = Open3.capture3("gcc", src, "-o", bin, "-fno-stack-protector", "-no-pie", "-O0")
    raise "build failed: #{err}" unless status.success?

    bin
  end

  # A non-PIE binary defining a local stage function and a data string:
  # the announces-nothing shape, where the symbol table is the
  # address source (sym_addr).
  def local_symbols(dir = Dir.mktmpdir("augure_symaddr"))
    build_symbol_holder(dir, "local_symbols", ["-no-pie"])
  end

  def local_symbols_pie(dir = Dir.mktmpdir("augure_symaddr_pie"))
    build_symbol_holder(dir, "local_symbols_pie", ["-pie", "-fPIE"])
  end

  def local_symbols_static(dir = Dir.mktmpdir("augure_symaddr_static"))
    build_symbol_holder(dir, "local_symbols_static", ["-static"])
  end

  def build_symbol_holder(dir, name, extra)
    src = File.join(dir, "#{name}.c")
    File.write(src, <<~C)
      #include <stdio.h>
      __attribute__((noinline, used)) void stage_one(void) { putchar('a'); }
      __attribute__((used)) char data_str[] = "hello";
      int main(void) { puts(data_str); stage_one(); return 0; }
    C
    bin = File.join(dir, name)
    _out, err, status = Open3.capture3("gcc", src, "-o", bin,
      "-fno-stack-protector", "-O0", *extra)
    raise "build failed: #{err}" unless status.success?

    bin
  end

  # A binary that IMPORTS a win-named function (the ret2csu shape: the
  # win lives in the companion library). The import is not a win HERE:
  # no win_symbol, no target_function.
  def importing_win(dir = Dir.mktmpdir("augure_win"))
    lib_src = File.join(dir, "libwin.c")
    File.write(lib_src, "void ret2win(void) {}\n")
    lib = File.join(dir, "libwin.so")
    _o, e, s = Open3.capture3("gcc", lib_src, "-shared", "-fPIC", "-o", lib)
    raise "lib build failed: #{e}" unless s.success?

    @last_built_lib = lib
    src = File.join(dir, "importer.c")
    # the volatile global keeps the relocation alive (the compiler
    # cannot fold it away); the function is never called
    File.write(src, <<~C)
      extern void ret2win(void);
      void (*volatile keep)(void) = ret2win;
      int main(void) { return 0; }
    C
    bin = File.join(dir, "importer")
    _o, e, s = Open3.capture3("gcc", src, "-L" + dir, "-lwin", "-o", bin,
      "-fno-stack-protector", "-no-pie", "-O0", "-Wl,-rpath," + dir)
    raise "build failed: #{e}" unless s.success?

    bin
  end

  # A binary that CALLS a function exported by a companion library, a
  # name that is neither libc nor win/flag-shaped: an application-
  # defined callable objective (an import resolving outside libc).
  def importing_app_function(dir = Dir.mktmpdir("augure_appobj"))
    lib_src = File.join(dir, "libapp.c")
    File.write(lib_src, "int compute_token(int x) { return x + 1; }\n")
    lib = File.join(dir, "libapp.so")
    _o, e, s = Open3.capture3("gcc", lib_src, "-shared", "-fPIC", "-o", lib)
    raise "lib build failed: #{e}" unless s.success?

    src = File.join(dir, "caller.c")
    File.write(src, <<~C)
      extern int compute_token(int);
      int main(int argc, char **argv) { return compute_token(argc); }
    C
    bin = File.join(dir, "caller")
    _o, e, s = Open3.capture3("gcc", src, "-L" + dir, "-lapp", "-o", bin,
      "-fno-stack-protector", "-no-pie", "-O0", "-Wl,-rpath," + dir)
    raise "build failed: #{e}" unless s.success?

    bin
  end

  # The companion-library shape: a .so that IMPORTS the win function
  # (its PLT stub carries the win name at a stub address). The win
  # symbol heuristic must not mistake the stub for a callable target:
  # a [qword win] payload pointing at a PLT stub jumps into the
  # resolver, not at the win.
  def win_importer_lib(dir = Dir.mktmpdir("augure_winlib"))
    src = File.join(dir, "libpwn.c")
    File.write(src, <<~C)
      #include <unistd.h>
      extern void ret2win(void);
      __attribute__((noinline)) void pwnme(void) {
          char small[8];
          read(0, small, 64);
          ret2win();
      }
    C
    lib = File.join(dir, "libpwn.so")
    # -fcf-protection: the .plt.sec layout (CFI) is where metasm
    # materializes the stub as a defined FUNC symbol in .dynsym, the
    # emporium companion libraries' shape
    _o, e, s = Open3.capture3("gcc", src, "-shared", "-fPIC", "-o", lib,
      "-fno-stack-protector", "-O0", "-fcf-protection=full")
    raise "lib build failed: #{e}" unless s.success?

    lib
  end

  # A shared object that DEFINES the win function: its symbol address
  # is module-relative (ET_DYN), the merged fact base must not carry
  # an address the runtime never maps at that value.
  def win_definer_lib(dir = Dir.mktmpdir("augure_wdeflib"))
    src = File.join(dir, "libwin.c")
    File.write(src, <<~C)
      #include <unistd.h>
      __attribute__((noinline)) void ret2win(void) {
          char small[8];
          read(0, small, 16);
      }
    C
    lib = File.join(dir, "libwin2.so")
    _o, e, s = Open3.capture3("gcc", src, "-shared", "-fPIC", "-o", lib,
      "-fno-stack-protector", "-O0")
    raise "lib build failed: #{e}" unless s.success?

    lib
  end

  # A sized copy whose length is an immediate too small to reach the
  # return slot: bounded, not the overflow. -fno-builtin keeps memcpy a
  # real call (the compiler would fold it away otherwise).
  def bounded_memcpy(dir = Dir.mktmpdir("augure_memcpy"))
    src = File.join(dir, "bounded.c")
    File.write(src, <<~C)
      #include <string.h>
      int main(void) {
          char src_buf[16] = "abcdefgh";
          char dst[8];
          memcpy(dst, src_buf, 4);
          return dst[0];
      }
    C
    bin = File.join(dir, "bounded")
    _out, err, status = Open3.capture3("gcc", src, "-o", bin, "-fno-stack-protector", "-no-pie", "-O0", "-fno-builtin")
    raise "build failed: #{err}" unless status.success?

    bin
  end

  # The ret2plt shape: the copy length rides in a register (the read's
  # count), so no immediate bounds the copy: the overflow is real.
  def unbounded_memcpy(dir = Dir.mktmpdir("augure_umemcpy"))
    src = File.join(dir, "unbounded.c")
    File.write(src, <<~C)
      #include <string.h>
      #include <unistd.h>
      __attribute__((noinline)) int vuln_copy(const char *src, long n) {
          char small[8];
          memcpy(small, src, n);
          return (int) n;
      }
      int main(void) {
          char big[512];
          ssize_t n = read(0, big, sizeof(big) - 1);
          if (n < 16) return 1;
          big[n] = 0;
          return vuln_copy(big, n);
      }
    C
    bin = File.join(dir, "unbounded")
    _out, err, status = Open3.capture3("gcc", src, "-o", bin, "-fno-stack-protector", "-no-pie", "-O0", "-fno-builtin")
    raise "build failed: #{err}" unless status.success?

    bin
  end

  # A sized stdin read whose immediate matches the buffer: bounded.
  def bounded_read(dir = Dir.mktmpdir("augure_bread"))
    src = File.join(dir, "bread.c")
    File.write(src, <<~C)
      #include <unistd.h>
      int main(void) {
          char buf[64];
          ssize_t n = read(0, buf, sizeof(buf) - 1);
          return (n > 0) ? buf[0] : 1;
      }
    C
    bin = File.join(dir, "bread")
    _out, err, status = Open3.capture3("gcc", src, "-o", bin, "-fno-stack-protector", "-no-pie", "-O0", "-fno-builtin")
    raise "build failed: #{err}" unless status.success?

    bin
  end

  # printf with a constant format: the classic safe call. -fno-builtin
  # keeps the call (gcc would fold printf("...") to puts otherwise).
  def printf_constant(dir = Dir.mktmpdir("augure_pconst"))
    src = File.join(dir, "pconst.c")
    File.write(src, <<~C)
      #include <stdio.h>
      int main(void) {
          printf("constant format\\n");
          return 0;
      }
    C
    bin = File.join(dir, "pconst")
    _out, err, status = Open3.capture3("gcc", src, "-o", bin, "-fno-stack-protector", "-no-pie", "-O0", "-fno-builtin")
    raise "build failed: #{err}" unless status.success?

    bin
  end

  # The fmtstr shape: the format argument is the attacker's buffer.
  def printf_stack(dir = Dir.mktmpdir("augure_pstack"))
    src = File.join(dir, "pstack.c")
    File.write(src, <<~C)
      #include <stdio.h>
      #include <unistd.h>
      int main(void) {
          char buf[64];
          ssize_t n = read(0, buf, sizeof(buf) - 1);
          if (n < 4) return 1;
          buf[n] = 0;
          printf(buf);
          return 0;
      }
    C
    bin = File.join(dir, "pstack")
    _out, err, status = Open3.capture3("gcc", src, "-o", bin, "-fno-stack-protector", "-no-pie", "-O0", "-fno-builtin")
    raise "build failed: #{err}" unless status.success?

    bin
  end

  # The dynamic-layer fixtures. A strcpy overflow whose vuln function the
  # static frame read names, so the metasm tracer can break it, watch the
  # return slot and prove the write. A moderate stdin input reaches the
  # sink without smashing the return slot; a long one overflows it.
  def dyn_overflow(dir = Dir.mktmpdir("augure_dyn"))
    src = File.join(dir, "dyn_overflow.c")
    File.write(src, <<~C)
      #include <string.h>
      #include <unistd.h>
      __attribute__((noinline)) void vuln(void) {
        char buf[64]; char line[300];
        int n = read(0, line, 300); line[n > 0 ? n : 0] = 0;
        strcpy(buf, line); /* unbounded: the overflow sink */
      }
      int main(void) { vuln(); return 0; }
    C
    bin = File.join(dir, "dyn_overflow")
    build(src, bin, ["-no-pie", "-g"])
  end

  # Prints a pointer into its OWN image (&main): the leak lands in the
  # program-image region, classified by range, not by symbol.
  def image_leak(dir = Dir.mktmpdir("augure_ileak"))
    src = File.join(dir, "image_leak.c")
    File.write(src, <<~C)
      #include <stdio.h>
      #include <unistd.h>
      __attribute__((noinline)) void vuln(void) { char buf[64]; read(0, buf, 256); }
      int main(void) {
        setvbuf(stdout, 0, 2, 0);
        printf("ptr %p\\n", (void *) &main);
        vuln(); return 0;
      }
    C
    bin = File.join(dir, "image_leak")
    build(src, bin, ["-no-pie", "-g"])
  end

  # Prints a libc pointer (&puts): the leak lands in the libc region.
  def libc_leak(dir = Dir.mktmpdir("augure_lleak"))
    src = File.join(dir, "libc_leak.c")
    File.write(src, <<~C)
      #include <stdio.h>
      #include <unistd.h>
      __attribute__((noinline)) void vuln(void) { char buf[64]; read(0, buf, 256); }
      int main(void) {
        setvbuf(stdout, 0, 2, 0);
        printf("ptr %p\\n", (void *) &puts);
        vuln(); return 0;
      }
    C
    bin = File.join(dir, "libc_leak")
    build(src, bin, ["-no-pie", "-g"])
  end

  # scanf("%s"): the input path truncates at whitespace and newline - the
  # transforming bytes an observation (not a hardcoded not_fact) finds.
  def scanf_word(dir = Dir.mktmpdir("augure_scanf"))
    src = File.join(dir, "scanf_word.c")
    File.write(src, <<~C)
      #include <stdio.h>
      __attribute__((noinline)) void vuln(void) { char buf[256]; scanf("%s", buf); }
      int main(void) { setvbuf(stdout, 0, 2, 0); vuln(); return 0; }
    C
    bin = File.join(dir, "scanf_word")
    build(src, bin, ["-no-pie", "-g"])
  end

  # A custom input filter: copies stdin into a stack buffer but STOPS at
  # any byte of a known reject set (the transforming/rejecting bytes an
  # observation must find exactly). The set is exposed for the spec.
  FILTER_REJECTS = [0x00, 0x0a, 0x2f, 0x3b, 0x7f, 0x80, 0xfe].freeze

  def byte_filter(dir = Dir.mktmpdir("augure_filter"))
    src = File.join(dir, "byte_filter.c")
    set = FILTER_REJECTS.map { |b| format("0x%02x", b) }.join(", ")
    File.write(src, <<~C)
      #include <unistd.h>
      static const unsigned char rejects[] = { #{set} };
      static unsigned char in[512]; /* raw input stays OFF the stack: only the filtered copy lands there */
      __attribute__((noinline)) void vuln(void) {
        volatile unsigned char buf[256];
        /* sentinel-fill so "the program never wrote this slot" is
           distinguishable from "the program copied a NUL here": the
           accepted-length probe counts only bytes actually stored, and
           an uninitialised 0x00 left by a NUL-truncated copy would read
           as an accepted NUL on hosts whose stack happens to be zeroed. */
        for (long j = 0; j < (long) sizeof(buf); j++) buf[j] = 0xcc;
        long n = read(0, in, sizeof(in));
        long o = 0;
        for (long i = 0; i < n && o < (long) sizeof(buf); i++) {
          int bad = 0;
          for (unsigned k = 0; k < sizeof(rejects); k++) if (in[i] == rejects[k]) bad = 1;
          if (bad) break;
          buf[o++] = in[i];
        }
      }
      int main(void) { vuln(); return 0; }
    C
    bin = File.join(dir, "byte_filter")
    build(src, bin, ["-no-pie", "-g"])
  end

  # fgets into a 16-byte buffer: a LENGTH cap (not a bad byte). The probe
  # run stops at 15 bytes whatever its content: the sweep must not blame
  # an innocent byte for the cap.
  def capped_input(dir = Dir.mktmpdir("augure_cap"))
    src = File.join(dir, "capped.c")
    File.write(src, <<~C)
      #include <stdio.h>
      __attribute__((noinline)) void vuln(void) { char buf[16]; fgets(buf, sizeof(buf), stdin); }
      int main(void) { vuln(); return 0; }
    C
    bin = File.join(dir, "capped")
    build(src, bin, ["-no-pie", "-g"])
  end

  # --- write_site attribution fixtures (D3) ---------------------------
  # Three ways the return slot gets overwritten, one per kind of writer:
  #   read_overflow   the KERNEL writes it (the read() syscall)
  #   inline_overflow user code writes it (a byte loop in the image)
  #   (dyn_overflow)  libc code writes it (strcpy)
  # The loop counters / raw buffer are static so the overflow reaches the
  # return slot without clobbering its own state.

  def read_overflow(dir = Dir.mktmpdir("augure_rdov"))
    src = File.join(dir, "read_overflow.c")
    File.write(src, <<~C)
      #include <unistd.h>
      __attribute__((noinline)) void vuln(void) {
        char buf[64];
        read(0, buf, 512); /* the count exceeds the buffer */
      }
      int main(void) { vuln(); return 0; }
    C
    build(src, File.join(dir, "read_overflow"), ["-no-pie", "-g", "-w", "-fno-builtin"])
  end

  def inline_overflow(dir = Dir.mktmpdir("augure_inov"))
    src = File.join(dir, "inline_overflow.c")
    File.write(src, <<~C)
      #include <unistd.h>
      static char raw[512];
      static long i, n;
      __attribute__((noinline)) void vuln(void) {
        volatile char buf[64];
        n = read(0, raw, 512);
        for (i = 0; i < n; i++) buf[i] = raw[i]; /* the copy is the program's own code */
      }
      int main(void) { vuln(); return 0; }
    C
    build(src, File.join(dir, "inline_overflow"), ["-no-pie", "-g", "-w", "-fno-builtin"])
  end

  # --- crash-class fixtures (V4) -------------------------------------
  # Each one really commits the named memory error when fed the matching
  # input, so the tracer / the C runtime observes it for real. The
  # length-driven ones read a decimal LENGTH from stdin (a short input,
  # well under the pipe buffer) and then run `len` bytes through a
  # 16/24/32-byte object: a length-prefixed copy with no bound check.

  # free() twice on the same chunk when the first stdin byte is "d":
  # glibc's tcache aborts with "free(): double free detected in tcache 2".
  def double_free(dir = Dir.mktmpdir("augure_dfree"))
    crash_fixture(dir, "double_free", <<~C)
      #include <stdlib.h>
      #include <unistd.h>
      int main(void) {
        char c;
        if (read(0, &c, 1) < 1) return 1;
        char *p = malloc(32);
        free(p);
        if (c == 'd') free(p);
        return 0;
      }
    C
  end

  # byte-wise write past a 32-byte heap object for `len` bytes: a big
  # length runs off the end of the [heap] mapping (a write fault just
  # past it). A plain `volatile` byte store (not memset) so the faulting
  # instruction is a simple `mov byte ptr [reg], imm` the tracer decodes
  # as a write on any CPU - glibc's SIMD memset lowers to stores whose
  # decoding is microarchitecture-dependent (mirrors heap_over_read).
  def heap_run_off(dir = Dir.mktmpdir("augure_hrun"))
    crash_fixture(dir, "heap_run_off", length_program(<<~C))
      volatile char *p = malloc(32);
      for (long i = 0; i < len; i++) p[i] = 'A';
      return p[0];
    C
  end

  # byte-wise read past a 32-byte heap object: a read fault just past
  # the end of the [heap] mapping.
  def heap_over_read(dir = Dir.mktmpdir("augure_hread"))
    crash_fixture(dir, "heap_over_read", length_program(<<~C))
      volatile char *p = malloc(32);
      volatile int s = 0;
      for (long i = 0; i < len; i++) s += p[i];
      return s;
    C
  end

  # a short overflow of a 24-byte chunk that smashes the top chunk's
  # size field: the next large malloc aborts with
  # "malloc(): corrupted top size".
  def heap_top_smash(dir = Dir.mktmpdir("augure_htop"))
    crash_fixture(dir, "heap_top_smash", length_program(<<~C))
      char *p = malloc(24);
      memset(p, 'A', len);
      char *q = malloc(2000);
      return q != 0;
    C
  end

  # a short overflow that corrupts the NEXT chunk's header, then frees
  # it: glibc aborts with "double free or corruption (out)" - a message
  # that does NOT distinguish a double free from header corruption, so
  # the triage must leave it unclassified.
  def heap_ambiguous_abort(dir = Dir.mktmpdir("augure_hamb"))
    crash_fixture(dir, "heap_ambiguous_abort", length_program(<<~C))
      char *p = malloc(24);
      char *q = malloc(24);
      char *r = malloc(24);
      memset(p, 'A', len);
      free(q);
      return r != 0;
    C
  end

  # byte-wise write past a 16-byte stack buffer for `len` bytes: a big
  # length runs off the top of the [stack] mapping (a write fault just
  # past it). A plain `volatile` byte store (not memset) so the faulting
  # instruction decodes as a write on any CPU (see heap_run_off). No vuln
  # function with a measurable frame, no input-carrying return-slot
  # write: it must NOT be called sof.
  def stack_run_off(dir = Dir.mktmpdir("augure_srun"))
    crash_fixture(dir, "stack_run_off", length_program(<<~C))
      volatile char b[16];
      for (long i = 0; i < len; i++) b[i] = 'A';
      return b[0];
    C
  end

  # byte-wise read past a 16-byte stack buffer: a read fault just past
  # the top of the [stack] mapping.
  def stack_over_read(dir = Dir.mktmpdir("augure_sread"))
    crash_fixture(dir, "stack_over_read", length_program(<<~C))
      volatile char b[16];
      volatile int s = 0;
      for (long i = 0; i < len; i++) s += b[i];
      return s;
    C
  end

  def length_program(body)
    <<~C
      #include <stdlib.h>
      #include <string.h>
      #include <unistd.h>
      int main(void) {
        char in[16] = {0};
        if (read(0, in, 15) < 1) return 1;
        long len = atol(in);
        #{body.gsub("\n", "\n  ").strip}
      }
    C
  end

  def crash_fixture(dir, name, source)
    src = File.join(dir, "#{name}.c")
    File.write(src, source)
    build(src, File.join(dir, name), ["-no-pie", "-g"])
  end

  # --- static sink fixtures (V5) -------------------------------------
  # One call to the sink, built -fno-builtin so the compiler keeps the
  # libc call (a PLT call site the static scan can see). The data they
  # touch is a global or an argument, never a frame buffer, so no
  # frame-read overflow is implied: these exercise the sink scan alone.

  def sink_program(name, source, dir = Dir.mktmpdir("augure_sink"))
    src = File.join(dir, "#{name}.c")
    File.write(src, source)
    bin = File.join(dir, name)
    _out, err, status = Open3.capture3("gcc", "-w", src, "-o", bin,
      "-fno-stack-protector", "-O0", "-no-pie", "-fno-builtin")
    raise "build failed: #{err}" unless status.success?

    bin
  end

  # gets(): no length argument at all.
  def sink_gets(dir = Dir.mktmpdir("augure_sink"))
    sink_program("sink_gets", <<~C, dir)
      char *gets(char *);
      char g[64];
      int main(void) { gets(g); return 0; }
    C
  end

  def sink_strcat(dir = Dir.mktmpdir("augure_sink"))
    sink_program("sink_strcat", <<~C, dir)
      char *strcat(char *, const char *);
      char g[64]; char h[64];
      int main(void) { strcat(g, h); return 0; }
    C
  end

  def sink_sprintf(dir = Dir.mktmpdir("augure_sink"))
    sink_program("sink_sprintf", <<~C, dir)
      int sprintf(char *, const char *, ...);
      char g[64];
      int main(int argc, char **argv) { sprintf(g, "%s", argv[0]); return 0; }
    C
  end

  def sink_vsprintf(dir = Dir.mktmpdir("augure_sink"))
    sink_program("sink_vsprintf", <<~C, dir)
      #include <stdarg.h>
      int vsprintf(char *, const char *, va_list);
      char g[64];
      int wrap(const char *f, ...) { va_list a; va_start(a, f); int r = vsprintf(g, f, a); va_end(a); return r; }
      int main(int argc, char **argv) { return wrap("%s", argv[0]); }
    C
  end

  # memcpy with a RUNTIME length (argc) vs a constant length.
  def sink_memcpy_variable(dir = Dir.mktmpdir("augure_sink"))
    sink_program("sink_memcpy_var", <<~C, dir)
      void *memcpy(void *, const void *, unsigned long);
      char g[64]; char h[512];
      int main(int argc, char **argv) { memcpy(g, h, (unsigned long) argc * 100); return 0; }
    C
  end

  def sink_memcpy_constant(dir = Dir.mktmpdir("augure_sink"))
    sink_program("sink_memcpy_const", <<~C, dir)
      void *memcpy(void *, const void *, unsigned long);
      char g[64]; char h[512];
      int main(void) { memcpy(g, h, 16); return 0; }
    C
  end

  def sink_memmove_variable(dir = Dir.mktmpdir("augure_sink"))
    sink_program("sink_memmove_var", <<~C, dir)
      void *memmove(void *, const void *, unsigned long);
      char g[64]; char h[512];
      int main(int argc, char **argv) { memmove(g, h, (unsigned long) argc * 100); return 0; }
    C
  end

  # read() into a fixed global buffer with a constant vs a runtime count.
  def sink_read_variable(dir = Dir.mktmpdir("augure_sink"))
    sink_program("sink_read_var", <<~C, dir)
      long read(int, void *, unsigned long);
      char g[64];
      int main(int argc, char **argv) { return (int) read(0, g, (unsigned long) argc * 256); }
    C
  end

  def sink_read_constant(dir = Dir.mktmpdir("augure_sink"))
    sink_program("sink_read_const", <<~C, dir)
      long read(int, void *, unsigned long);
      char g[64];
      int main(void) { return (int) read(0, g, 32); }
    C
  end

  def sink_heap(dir = Dir.mktmpdir("augure_sink"))
    sink_program("sink_heap", <<~C, dir)
      void *malloc(unsigned long);
      void free(void *);
      int main(void) { char *p = malloc(32); free(p); return 0; }
    C
  end

  # calloc and realloc (the free-less heap indicators).
  def sink_heap_resize(dir = Dir.mktmpdir("augure_sink"))
    sink_program("sink_heap_resize", <<~C, dir)
      void *calloc(unsigned long, unsigned long);
      void *realloc(void *, unsigned long);
      int main(int argc, char **argv) { char *p = calloc(argc, 16); p = realloc(p, 64); return p != 0; }
    C
  end

  # printf with a format that is NOT a literal (an argument).
  def sink_printf_nonliteral(dir = Dir.mktmpdir("augure_sink"))
    sink_program("sink_printf_nl", <<~C, dir)
      int printf(const char *, ...);
      int main(int argc, char **argv) { return printf(argv[1]); }
    C
  end

  # the control: printf with a literal format is not a candidate.
  def sink_printf_literal(dir = Dir.mktmpdir("augure_sink"))
    sink_program("sink_printf_lit", <<~C, dir)
      int printf(const char *, ...);
      int main(int argc, char **argv) { return printf("%d %s\\n", argc, argv[0]); }
    C
  end

  # fprintf's format is its SECOND argument: non-literal here.
  def sink_fprintf_nonliteral(dir = Dir.mktmpdir("augure_sink"))
    sink_program("sink_fprintf_nl", <<~C, dir)
      int fprintf(void *, const char *, ...);
      extern void *stderr;
      int main(int argc, char **argv) { return fprintf(stderr, argv[1]); }
    C
  end

  # snprintf: bounded, but the bound can be a runtime value or the
  # format an argument. The control has a constant size and a literal.
  def sink_snprintf_variable(dir = Dir.mktmpdir("augure_sink"))
    sink_program("sink_snprintf_var", <<~C, dir)
      int snprintf(char *, unsigned long, const char *, ...);
      char g[64];
      int main(int argc, char **argv) { return snprintf(g, (unsigned long) argc * 100, "%s", argv[0]); }
    C
  end

  def sink_snprintf_nonliteral(dir = Dir.mktmpdir("augure_sink"))
    sink_program("sink_snprintf_nl", <<~C, dir)
      int snprintf(char *, unsigned long, const char *, ...);
      char g[64];
      int main(int argc, char **argv) { return snprintf(g, 64, argv[1]); }
    C
  end

  def sink_snprintf_safe(dir = Dir.mktmpdir("augure_sink"))
    sink_program("sink_snprintf_safe", <<~C, dir)
      int snprintf(char *, unsigned long, const char *, ...);
      char g[64];
      int main(int argc, char **argv) { return snprintf(g, 64, "%s", argv[0]); }
    C
  end

  def sink_vsnprintf_variable(dir = Dir.mktmpdir("augure_sink"))
    sink_program("sink_vsnprintf_var", <<~C, dir)
      #include <stdarg.h>
      int vsnprintf(char *, unsigned long, const char *, va_list);
      char g[64];
      int wrap(unsigned long n, const char *x, ...) { va_list a; va_start(a, x); int r = vsnprintf(g, n, "%s", a); va_end(a); return r; }
      int main(int argc, char **argv) { return wrap((unsigned long) argc * 100, "x", argv[0]); }
    C
  end

  def sink_vsnprintf_safe(dir = Dir.mktmpdir("augure_sink"))
    sink_program("sink_vsnprintf_safe", <<~C, dir)
      #include <stdarg.h>
      int vsnprintf(char *, unsigned long, const char *, va_list);
      char g[64];
      int wrap(const char *x, ...) { va_list a; va_start(a, x); int r = vsnprintf(g, 64, "%s", a); va_end(a); return r; }
      int main(int argc, char **argv) { return wrap("x", argv[0]); }
    C
  end

  # strncat with a runtime vs a constant count.
  def sink_strncat_variable(dir = Dir.mktmpdir("augure_sink"))
    sink_program("sink_strncat_var", <<~C, dir)
      char *strncat(char *, const char *, unsigned long);
      char g[64]; char h[512];
      int main(int argc, char **argv) { strncat(g, h, (unsigned long) argc * 100); return 0; }
    C
  end

  def sink_strncat_constant(dir = Dir.mktmpdir("augure_sink"))
    sink_program("sink_strncat_const", <<~C, dir)
      char *strncat(char *, const char *, unsigned long);
      char g[64]; char h[512];
      int main(void) { strncat(g, h, 16); return 0; }
    C
  end

  # the control: no dangerous call at all.
  def sink_none(dir = Dir.mktmpdir("augure_sink"))
    sink_program("sink_none", <<~C, dir)
      int puts(const char *);
      int main(void) { return puts("hello"); }
    C
  end

  # --- sanitizer fixtures (V2) ---------------------------------------
  # Synthetic C SOURCES (the sanitizer backend needs the source: it
  # builds its own -fsanitize binary). Each reads one integer from stdin;
  # a benign value runs clean, the trigger value hits exactly one bug.

  SANITIZER_SOURCES = {
    # memset past a malloc(8) object: a heap WRITE of 32 bytes.
    heap_write: <<~C,
      #include <stdlib.h>
      #include <string.h>
      int main(void) {
        char line[16]; ssize_t r = read(0, line, sizeof line - 1); if (r < 1) return 1; line[r] = 0;
        int n = atoi(line);
        char *p = malloc(8);
        memset(p, 'A', n);
        free(p);
        return 0;
      }
    C
    # one byte store at p[n]: n == 8 is exactly one byte past the object.
    heap_off_by_one: <<~C,
      #include <stdlib.h>
      int main(void) {
        char line[16]; ssize_t r = read(0, line, sizeof line - 1); if (r < 1) return 1; line[r] = 0;
        int n = atoi(line);
        char *p = malloc(8);
        p[n] = 1;
        free(p);
        return 0;
      }
    C
    # a heap READ well inside the redzone, not adjacent to the object.
    heap_read: <<~C,
      #include <stdlib.h>
      int main(void) {
        char line[16]; ssize_t r = read(0, line, sizeof line - 1); if (r < 1) return 1; line[r] = 0;
        int n = atoi(line);
        char *p = malloc(8);
        volatile char c = p[n];
        (void)c;
        free(p);
        return 0;
      }
    C
    stack_write: <<~C,
      #include <string.h>
      #include <stdlib.h>
      int main(void) {
        char line[16]; ssize_t r = read(0, line, sizeof line - 1); if (r < 1) return 1; line[r] = 0;
        int n = atoi(line);
        char buf[8];
        memset(buf, 'A', n);
        return buf[0] == 0;
      }
    C
    global_write: <<~C,
      #include <string.h>
      #include <stdlib.h>
      char table[8];
      int main(void) {
        char line[16]; ssize_t r = read(0, line, sizeof line - 1); if (r < 1) return 1; line[r] = 0;
        int n = atoi(line);
        memset(table, 'A', n);
        return table[0] == 0;
      }
    C
    use_after_free: <<~C,
      #include <stdlib.h>
      int main(void) {
        char line[16]; ssize_t r = read(0, line, sizeof line - 1); if (r < 1) return 1; line[r] = 0;
        int n = atoi(line);
        char *p = malloc(8);
        free(p);
        if (n) p[0] = 1;
        return 0;
      }
    C
    double_free: <<~C,
      #include <stdlib.h>
      int main(void) {
        char line[16]; ssize_t r = read(0, line, sizeof line - 1); if (r < 1) return 1; line[r] = 0;
        int n = atoi(line);
        char *p = malloc(8);
        free(p);
        if (n) free(p);
        return 0;
      }
    C
    # UBSan: signed addition past INT_MAX.
    signed_overflow: <<~C,
      #include <limits.h>
      #include <stdlib.h>
      int main(void) {
        char line[16]; ssize_t r = read(0, line, sizeof line - 1); if (r < 1) return 1; line[r] = 0;
        volatile int n = atoi(line);
        volatile int x = INT_MAX;
        x = x + n;
        return x == 0;
      }
    C
    clean: <<~C
      #include <stdlib.h>
      #include <string.h>
      int main(void) {
        char line[16]; ssize_t r = read(0, line, sizeof line - 1); if (r < 1) return 1; line[r] = 0;
        char *p = malloc(64);
        memset(p, 'A', 8);
        free(p);
        return 0;
      }
    C
  }.freeze

  # Write one sanitizer fixture's source into +dir+; returns the path.
  def sanitizer_source(name, dir = Dir.mktmpdir("augure_san"))
    path = File.join(dir, "#{name}.c")
    File.write(path, "#include <unistd.h>\n" + SANITIZER_SOURCES.fetch(name))
    path
  end

  def build(src, bin, extra)
    _out, err, status = Open3.capture3("gcc", src, "-o", bin,
      "-fno-stack-protector", "-O0", *extra)
    raise "build failed: #{err}" unless status.success?

    bin
  end

  def local_system(dir = Dir.mktmpdir("augure_local"))
    # a binary whose ONLY interesting symbol is a LOCAL function named
    # exactly `system`: the ret2plt trap - if the profiler emits
    # plt("system") for a non-import, the decision layer believes a
    # PLT stub exists that does not.
    src = File.join(dir, "local_system.c")
    File.write(src, <<~C)
      __attribute__((noinline)) int system(int a) { return a + 1; }
      int main(void) { return system(41) - 41; }
    C
    bin = File.join(dir, "local_system")
    _out, err, status = Open3.capture3("gcc", src, "-o", bin, "-fno-stack-protector", "-O0")
    raise "build failed: #{err}" unless status.success?

    bin
  end

  # --- seccomp fixtures (C4) -----------------------------------------
  # Each one is compiled, never run: the static scan reads the call site.
  # -fno-builtin keeps prctl/syscall real PLT calls; constants are
  # spelled as numbers so no header is needed.

  def seccomp_program(name, source, dir = Dir.mktmpdir("augure_secc"))
    sink_program(name, source, dir)
  end

  # prctl(PR_SET_NAME, ...): a benign use of prctl.
  def prctl_set_name(dir = Dir.mktmpdir("augure_secc"))
    seccomp_program("prctl_set_name", <<~C, dir)
      int prctl(int, ...);
      int main(void) { return prctl(15 /* PR_SET_NAME */, "worker", 0, 0, 0); }
    C
  end

  # prctl(PR_SET_DUMPABLE, 0) with the command spilled to a frame slot
  # at -O0: a memory-carried value the register trace cannot follow.
  def prctl_set_dumpable(dir = Dir.mktmpdir("augure_secc"))
    seccomp_program("prctl_set_dumpable", <<~C, dir)
      int prctl(int, ...);
      int main(void) { int cmd = 4; /* PR_SET_DUMPABLE */ return prctl(cmd, 0, 0, 0, 0); }
    C
  end

  # prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT): installs a filter mode.
  def prctl_set_seccomp(dir = Dir.mktmpdir("augure_secc"))
    seccomp_program("prctl_set_seccomp", <<~C, dir)
      int prctl(int, ...);
      int main(void) { return prctl(22 /* PR_SET_SECCOMP */, 1 /* STRICT */, 0, 0, 0); }
    C
  end

  # the command is a runtime value: the subcommand cannot be read statically.
  def prctl_runtime_command(dir = Dir.mktmpdir("augure_secc"))
    seccomp_program("prctl_runtime_cmd", <<~C, dir)
      int prctl(int, ...);
      int main(int argc, char **argv) { return prctl(argc, 0, 0, 0, 0); }
    C
  end

  # libc's syscall() wrapper with the seccomp(2) number (317 on x86-64).
  def syscall_seccomp(dir = Dir.mktmpdir("augure_secc"))
    seccomp_program("syscall_seccomp", <<~C, dir)
      long syscall(long, ...);
      int main(void) { return (int) syscall(317 /* seccomp(2) */, 0, 0, 0); }
    C
  end

  # the same wrapper with another syscall number: not seccomp.
  def syscall_getpid(dir = Dir.mktmpdir("augure_secc"))
    seccomp_program("syscall_getpid", <<~C, dir)
      long syscall(long, ...);
      int main(void) { return (int) syscall(39 /* getpid */); }
    C
  end

  # an inline `syscall` instruction with rax = 317.
  def inline_seccomp_syscall(dir = Dir.mktmpdir("augure_secc"))
    seccomp_program("inline_seccomp", <<~C, dir)
      __attribute__((noinline)) long raw(void) {
        long r;
        __asm__ volatile("mov $317, %%eax\\n\\txor %%edi, %%edi\\n\\txor %%esi, %%esi\\n\\txor %%edx, %%edx\\n\\tsyscall" : "=a"(r) :: "rdi", "rsi", "rdx", "rcx", "r11", "memory");
        return r;
      }
      int main(void) { return (int) raw(); }
    C
  end

  # an inline prctl(PR_SET_SECCOMP) through the raw syscall (rax = 157, rdi = 22).
  def inline_prctl_seccomp(dir = Dir.mktmpdir("augure_secc"))
    seccomp_program("inline_prctl_seccomp", <<~C, dir)
      __attribute__((noinline)) long raw(void) {
        long r;
        __asm__ volatile("mov $157, %%eax\\n\\tmov $22, %%edi\\n\\tmov $1, %%esi\\n\\txor %%edx, %%edx\\n\\tsyscall" : "=a"(r) :: "rdi", "rsi", "rdx", "rcx", "r11", "memory");
        return r;
      }
      int main(void) { return (int) raw(); }
    C
  end

  # no prctl, no seccomp at all.
  def seccomp_free(dir = Dir.mktmpdir("augure_secc"))
    sink_none(dir)
  end

  # A dynamically linked binary with PARTIAL RELRO: the GOT is
  # writable, the got_overwrite family gate. The flags are explicit:
  # the toolchain default is full RELRO on hardened distros.
  def partial_relro(dir = Dir.mktmpdir("augure_relro"))
    build_symbol_holder(dir, "partial_relro", ["-Wl,-z,lazy"])
  end

  # The full-RELRO variant. The GOT is sealed - the gate must stay shut.
  def full_relro(dir = Dir.mktmpdir("augure_relro"))
    build_symbol_holder(dir, "full_relro", ["-Wl,-z,relro,-z,now"])
  end
end
