# Examples

`recording/` is an invented recording of `make package` on a four-CPU machine. No real program was traced. Print it with
`tracerecheck show examples/recording`.

`audit/` holds rules and three recordings, all invented as well: `kept` follows the rules, `broken` does not, and in
`gap` one program start is missing. Compare them with `tracerecheck audit examples/audit/broken examples/audit/rules.toml`.
