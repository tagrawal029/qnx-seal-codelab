#!/usr/bin/env python3
# SPDX-License-Identifier: 0BSD
# Regenerate codelab.md from codelab.tmpl.md, inlining src/ files at {{FILE:name}}
# so the code in the codelab never drifts from the code that was tested.
import os, re
here = os.path.dirname(os.path.abspath(__file__))
t = open(os.path.join(here, "codelab.tmpl.md")).read()
out = re.sub(r"\{\{FILE:([^}]+)\}\}",
             lambda m: open(os.path.join(here, "src", m.group(1))).read().rstrip("\n"), t)
open(os.path.join(here, "codelab.md"), "w").write(out)
print("codelab.md:", len(out.splitlines()), "lines")
