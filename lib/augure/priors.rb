# frozen_string_literal: true

module Augure
  # AG-derived priors (200 synthetic targets, seed 42) encoding the weight
  # inversions the genetic algorithm found against human intuition:
  # humans overweighted shellcode/ret2libc and underweighted ret2plt/fmtstr.
  AG_PRIORS = {
    "shellcode" => [5, 13],
    "ret2libc" => [2, 18],
    "rop" => [10, 10],
    "fmtstr_write" => [12, 8],
    "ret2plt" => [15, 5],
    "ret2func" => [16, 4],
    "srop" => [4, 6],
    "dlresolve" => [3, 7],
    "heap_fastbin" => [3, 7],
    "heap_tcache" => [4, 6],
    "heap_overwrite" => [12, 8],
    "ret2plt_leak" => [8, 4]
  }.freeze

  # Priors for techniques the AG simulation did not cover. Authored from
  # documented public suites (ROP Emporium, Protostar, exploit.education
  # Phoenix write-ups) and calibrated with KB pseudo-counts - declared as
  # authored constants, not as measured results.
  EXTENDED_PRIORS = {
    "fmtstr_leak" => [13, 7],   # leaks are enablers: they defeat PIE/canary
    "ret2csu" => [14, 6],       # reliable when the csu gadgets exist
    "stack_pivot" => [13, 7],   # required under stack-space constraints
    # mr18-10rep diag: got_overwrite has NO exploit in the ronin repos and
    # NO build layout - a head it holds is a dead attempt 0. Capped below
    # the buildable draw (ret2libc 0.358, srop 0.5, the pack specialists)
    # so it stays applicable as a last resort without dominating a family.
    "got_overwrite" => [5, 19],
    # The MR7 lab techniques (trails pilot mr11/mr12): the AG simulation
    # never scored them. Authored from what the pilot measured - the lab
    # flagged routes starvation kept undrawn, so the priors state the
    # pilot observation, not the write-ups claims.
    "jop" => [8, 4],                   # the lab flagged the route: applicable, starved at [6,14]
    "ret2vdso" => [6, 12],             # applicable, never drawn: capped below ret2libc leak-first mean
    "ret2partial_overwrite" => [8, 8], # applicable, never measured on the pilot
    "setcontext_srop" => [5, 3],       # the lab flagged 1/9: the frame needs the exact sym tail
    "one_gadget" => [6, 12],           # applicable, never measured: capped below the frozen heap verdicts
    "got_partial_overwrite" => [8, 8]  # applicable, never measured on the pilot
  }.freeze
end
