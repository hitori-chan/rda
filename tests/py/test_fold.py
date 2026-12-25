"""Fold rules over the printed C (python/rda/fold.py)."""

import unittest

from load import module

fold = module("fold.py")

# An inlined lock as Hex-Rays prints it: its variables and its line breaks
# differ from one place to the next.
C = """\
void f()
{
  v42 = cur_thread;
  v43 = g_lock & 3;
  v44 = v43;
  atomic_compare_exchange_strong_explicit(
    &g_lock,
    (unsigned __int64 *)&v44,
    v43 | (unsigned __int64)cur_thread,
    memory_order_relaxed,
    memory_order_relaxed);
  if ( v44 != v43 && v42 != (void *)(g_lock & 0xFFFFFFFFFFFFFFFCLL) )
    lock_slow();
  work(1);
  v7 = cur_thread;
  v8 = other_lock & 3;
  v9 = v8;
  atomic_compare_exchange_strong_explicit(&other_lock, &v9, v8 | (unsigned __int64)cur_thread, memory_order_relaxed, memory_order_relaxed);
  if ( v9 != v8 && v7 != (void *)(other_lock & 0xFFFFFFFFFFFFFFFCLL) )
    lock_slow();
}""".splitlines()

LOCK = fold.Rule(
    "lock",
    """
    $t = cur_thread;
    $a = $lock & 3;
    $b = $a;
    atomic_compare_exchange_strong_explicit(&$lock, $_, $a | (unsigned __int64)cur_thread,
                                            memory_order_relaxed, memory_order_relaxed);
    if ( $b != $a && $t != (void *)($lock & 0xFFFFFFFFFFFFFFFCLL) )
      lock_slow();
    """,
    "LOCK(&$lock);",
)


def shown(lines, rules):
    units, counts = fold.apply(lines, rules)
    return [lines[ns[0]] if text is None else text for ns, text, _ in units], units, counts


class FoldTest(unittest.TestCase):
    def test_lines_and_spacing_dont_matter(self):
        out, units, counts = shown(C, [LOCK])
        self.assertEqual(
            out,
            ["void f()", "{", "  LOCK(&g_lock);", "  work(1);", "  LOCK(&other_lock);", "}"],
        )
        self.assertEqual(counts, {"lock": 2})
        self.assertEqual(units[2][0], tuple(range(2, 13)))  # the lines it stands for
        self.assertEqual(units[2][2], "lock")

    def test_a_placeholder_is_the_same_each_time(self):
        lines = ["  v1 = a & 3;", "  v2 = v1;", "  v1 = b & 3;", "  v3 = v4;"]
        rule = fold.Rule("r", "$x = $y & 3;\n$z = $x;", "SAME($y)")
        out, _, counts = shown(lines, [rule])
        self.assertEqual(out, ["  SAME(a)", "  v1 = b & 3;", "  v3 = v4;"])
        self.assertEqual(counts, {"r": 1})

    def test_whole_lines_only(self):
        # the match would end inside a line: no fold
        lines = ["  x = 1; y = 2;", "  z = 3;"]
        out, _, counts = shown(lines, [fold.Rule("r", "x = 1;", "ONE")])
        self.assertEqual(out, lines)
        self.assertEqual(counts, {})

    def test_any_statements_and_a_block(self):
        lines = [
            "  if ( (debug_flags & 4) != 0 )",
            "  {",
            '    log("a %d", v1);',
            "    v2 = 3;",
            "  }",
            "  done();",
        ]
        rule = fold.Rule("debug", "if ( (debug_flags & $_) != 0 ) { ... }", "")
        out, _, counts = shown(lines, [rule])
        self.assertEqual(out, ["  done();"])  # an empty replace: the lines go
        self.assertEqual(counts, {"debug": 1})

    def test_an_expression_stays_in_its_statement(self):
        # $e cannot take `a; b`: the rule needs one statement
        lines = ["  f(a);", "  g(b);"]
        out, _, _ = shown(lines, [fold.Rule("r", "f($e); g($e);", "X")])
        self.assertEqual(out, lines)

    def test_bad_rules(self):
        with self.assertRaisesRegex(ValueError, "no C of its own"):
            fold.Rule("r", "$a $b", "x")
        with self.assertRaisesRegex(ValueError, r"replace has \$c"):
            fold.Rule("r", "f($a);", "g($c);")
        with self.assertRaisesRegex(ValueError, "one line"):
            fold.Rule("r", "f($a);", "g($a);\nh();")


# Go's own code as Hex-Rays prints it (an arm64 build, GOARM64 v8.0).
GO = """\
__int64 __golang f(T *a1, __int64 a2)
{
  __int64 v2, v4, v5;

  while ( (unsigned __int64)&v12 <= *(_QWORD *)(v2 + 0x10) )
  {
    v13 = a1;
    runtime.morestack_noctxt();
    a1 = v13;
  }
  if ( (byte_10016662B & 1) != 0 )
  {
    v4 = atomic_fetch_add(&a1->n, 1u) + 1;
  }
  else
  {
    do
    {
      v5 = __ldaxr((unsigned int *)&a1->n);
      v4 = v5 + 1;
    }
    while ( __stlxr(v4, (unsigned int *)&a1->n) != 0 );
  }
  if ( (runtime.arm64HasATOMICS & 1) != 0 )
  {
    v36 = 0;
    atomic_compare_exchange_strong(v35, (unsigned int *)&v36, 1u);
    v37 = v36 == 0;
  }
  else
  {
    do
      v38 = __ldaxr((unsigned int *)v35);
    while ( v38 == 0 && __stlxr(1u, (unsigned int *)v35) != 0 );
    v37 = v38 == 0;
  }
  return v4 + v37;
}""".splitlines()


def go_shown(lines):
    units, counts = fold.apply(lines, [], fold.go(lines))
    return [(ns, lines[ns[0]] if text is None else text) for ns, text, _ in units], counts


class GoTest(unittest.TestCase):
    def test_stack_check_and_atomics(self):
        out, counts = go_shown(GO)
        self.assertEqual(counts, {fold.GO_STACK: 1, fold.GO_ATOMIC: 2})
        text = [t for _, t in out]
        self.assertEqual(
            text[3:],
            [
                "",
                "  v4 = atomic_fetch_add(&a1->n, 1u) + 1;",
                "  v36 = 0;",
                "  atomic_compare_exchange_strong(v35, (unsigned int *)&v36, 1u);",
                "  v37 = v36 == 0;",
                "  return v4 + v37;",
                "}",
            ],
        )
        # each kept line is its own: numbered as it is in the whole C, the
        # first standing for the lines left out too
        lse = GO.index("    v4 = atomic_fetch_add(&a1->n, 1u) + 1;")
        first = next(ns for ns, t in out if "atomic_fetch_add" in t)
        self.assertEqual(first[0], lse)
        self.assertEqual(sorted(first), list(range(lse - 2, lse + 11)))
        cas = [ns for ns, t in out if "v36" in t or "v37 = " in t]
        self.assertEqual([ns[0] for ns in cas], [lse + 13, lse + 14, lse + 15])
        self.assertEqual([len(ns) for ns in cas], [11, 1, 1])

    def test_one_statement_forms(self):
        lines = [
            "void f()",
            "{",
            "  while ( (unsigned __int64)&retaddr <= *(_QWORD *)(v0 + 0x10) )",
            "    runtime.morestack_noctxt(v1, v2, a3, v4);",  # IDA's prototype
            "  if ( (byte_X & 1) != 0 )",
            "    return atomic_exchange(a1, a2);",
            "  do",
            "    v2 = __ldaxr((unsigned __int64 *)a1);",
            "  while ( __stlxr(a2, (unsigned __int64 *)a1) != 0 );",
            "  return v2;",
            "}",
        ]
        out, counts = go_shown(lines)
        self.assertEqual(counts, {fold.GO_STACK: 1, fold.GO_ATOMIC: 1})
        self.assertEqual([t for _, t in out], ["void f()", "{", "  return atomic_exchange(a1, a2);", "}"])

    def test_left_as_they_are(self):
        # a label a goto reaches inside the stack check, the function's body
        # in its loop, and a loop setting what the code after reads
        lines = [
            "void f()",
            "{",
            "  while ( (unsigned __int64)&v44 <= *(_QWORD *)(v1 + 0x10) )",
            "  {",
            "LABEL_74:",
            "    v30 = a1;",
            "    runtime.morestack_noctxt();",
            "    a1 = v30;",
            "  }",
            "  while ( 1 )",
            "  {",
            "    if ( (unsigned __int64)&v3 > *(_QWORD *)(v0 + 0x10) )",
            "      break;",
            "    runtime.morestack_noctxt();",
            "  }",
            "  if ( (byte_X & 1) != 0 )",
            "  {",
            "    v22 = atomic_fetch_or(v20, v21);",
            "  }",
            "  else",
            "  {",
            "    do",
            "    {",
            "      a7 = __ldaxr((unsigned __int8 *)v20);",
            "      v22 = a7 | v21;",
            "    }",
            "    while ( __stlxr(a7 | v21, (unsigned __int8 *)v20) != 0 );",
            "  }",
            "  g(a7);",
            "}",
        ]
        out, counts = go_shown(lines)
        self.assertEqual(counts, {})
        self.assertEqual([t for _, t in out], lines)

    def test_with_rules(self):
        rule = fold.Rule("ret", "return v4 + v37;", "RET();")
        units, counts = fold.apply(GO, [rule], fold.go(GO))
        self.assertEqual(counts, {fold.GO_STACK: 1, fold.GO_ATOMIC: 2, "ret": 1})
