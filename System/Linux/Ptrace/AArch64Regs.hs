{-# LANGUAGE TemplateHaskell #-}

module System.Linux.Ptrace.AArch64Regs where

import Data.Word
import Foreign.Storable
import System.Linux.Ptrace.GenStruct

-- | AArch64 user_regs_struct layout:
-- struct user_regs_struct {
--     unsigned long long regs[31];  // x0-x30
--     unsigned long long sp;        // stack pointer
--     unsigned long long pc;        // program counter
--     unsigned long long pstate;    // processor state
-- };
-- Total size: 34 * 8 = 272 bytes

genStruct "AArch64Regs"
  [ "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"
  , "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15"
  , "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23"
  , "x24", "x25", "x26", "x27", "x28", "x29", "x30"
  , "sp", "pc", "pstate"
  ] [t|Word64|]
