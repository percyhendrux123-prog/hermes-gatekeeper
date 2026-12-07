#!/usr/bin/env python3
"""Fixed-role Grok PostToolUse entry point, never a veto."""
import sys

sys.dont_write_bytecode = True
from grok_hook import main

if __name__ == '__main__':
    sys.exit(main('PostToolUse'))