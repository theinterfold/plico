```rust
use plico_math::rns::{self, Poly};
type Left = Poly<'static, rns::Coeff, &'static mut [u64]>;
type Right = Poly<'static, rns::Coeff, &'static [u64]>;
let _: fn(&mut Left, &Right) -> _ = Poly::try_add_assign;
```

```compile_fail
use plico_math::rns::{self, Poly};
type Left = Poly<'static, rns::Coeff, &'static mut [u64]>;
type Right = Poly<'static, rns::Ntt, &'static [u64]>;
let _: fn(&mut Left, &Right) -> _ = Poly::try_add_assign;
```
