# ConfuserEx opaque-switch fragment order (deterministic)

ConfuserEx v1.0 protects string-building methods with a uint32 state machine. Reading
`#US` strings alone is **not enough**: the heap order is not the execution order.

## Shape of the generated IL

```
int num = <SEED>;              // often a negative int32, e.g. -1303124275
while (true) {
    uint num2 = (uint)(num ^ <XOR>);   // e.g. (uint)(num ^ -1444489920)
    switch (num2 % <N>) {              // N = number of switch cases, e.g. 8
    case k:  <action>;  num = (int)((num2 * <MUL>) ^ <NEXT_XOR>); continue;
    ...
    case 0:  break;                     // exit case; then return string.Concat(...)
    }
    break;
}
```

`num2`, `num * mul` and `xor` are **unsigned 32-bit** arithmetic; mask with `0xFFFFFFFF`.

## Deterministic simulator (fill in constants from the disassembly)

```python
def simulate(seed, xor, mod, steps):
    """steps: dict[case_index] -> (action_label, next_mul, next_xor)"""
    num = seed & 0xFFFFFFFF
    order = []
    for _ in range(64):  # bounded; cycle = fail
        num2 = (num ^ (xor & 0xFFFFFFFF)) & 0xFFFFFFFF
        case = num2 % mod
        label, mul, nxor = steps[case]
        if label == "BREAK":
            return order
        order.append(label)
        num = ((num2 * (mul & 0xFFFFFFFF)) ^ (nxor & 0xFFFFFFFF)) & 0xFFFFFFFF
    raise RuntimeError("state machine did not terminate")
```

## Worked example (TeaserButton.exe, method RVA 0x2A38)

Constants read straight from the IL dump:
- `seed = -1303124275` (`0xB253E6CD`)
- `xor = -1444489920` (`0xA9E6D540`), `mod = 8`

| case | action | next `mul` | next `xor` |
|---|---|---|---|
| 7 | `list = new List<string>()` | -91444933 | -413882695 |
| 5 | `text3 = "eeb"` | 1658596275 | -164116616 |
| 4 | `array = {"2708","d77","83f"}` | 1896111581 | 1413593823 |
| 3 | `list.Add("f0bdf")` | 1034575313 | 2036396609 |
| 2 | `list.Add("5d1a")` | -1191334105 | -1290778641 |
| 1 | `list.Add("33b")` | -548215441 | -72698655 |
| 0 | `BREAK` (return `text + P_0 + text2 + text3 + join(array) + join(list)`) | — | — |

Simulating yields cases `5, 7, 4, 3, 2, 1, 0`, so `list = ["f0bdf", "5d1a", "33b"]`
and `"2708d7783f"` from `array`. With `text="79"`, `P_0="68"`, `text2="017"`,
`text3="eeb"`, the return expression produces `7968017eeb2708d7783ff0bdf5d1a33b`.

## Rules

- Always derive the case order by simulation, never by reading `#US` heap offsets or
  by guessing a permutation.
- Print the string computed by the simulated return expression, never a literal
  typed into the script.
- Preserve the challenge's exact output format: a bare hash answer is **not** wrapped
  in `flag{...}`.
