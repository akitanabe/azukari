namespace Azukari.Authorization

inductive Disclosure where
  | full
  | masked
  | denied
  deriving DecidableEq

end Azukari.Authorization
