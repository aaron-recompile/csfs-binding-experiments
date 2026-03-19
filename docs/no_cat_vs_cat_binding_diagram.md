# No CAT vs CAT - Binding Strength Sketch

## Side-by-side mini diagram

```text
No CAT path                                  With CAT path
----------------------------------------     ----------------------------------------
fixed/pre-agreed message m                   message built in execution: m = part_a || part_b || ...
e = H(R, m, P)                               e = H(R, m_exec, P)
reveal s, extract r = s - e                  reveal s, extract r = s - e
check r*G == R                               check r*G == R
binding depends on pre-fixed m choices       binding also depends on script-enforced assembly path
```

## Practical interpretation

- **No CAT**:
  - Often easier to prototype.
  - Message source can be less expressive.
  - Structural constraints are weaker if message layout is mostly off-script.

- **With CAT**:
  - Message can be assembled from script/witness fragments at execution time.
  - Better control over "what exactly is being signed/verified".
  - Usually stronger structural binding and better mutation-test surface.

## Important caveat

Neither side-by-side path alone proves full adaptor-signature equivalence.  
Both are execution-level constructions until validated by broader adversarial and boundary tests.
