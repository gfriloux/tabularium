# Exposure

A CVE of severity 9 or more is urgent only when the package is exposed on the
host. A CVE listed in CISA KEV is urgent whatever the exposure. A severe CVE on
a package that is not exposed is counted and listed apart (`severe, not exposed`),
never dropped.

## What is deduced

| Source | Exposed |
|---|---|
| `services.<n>` enabled by the configuration, with a `package` option | yes, label `<n>` |
| `home-manager.users.<u>.services.<n>`, same rule | yes |
| `services.<n>` that NixOS enables by itself (`nscd`) | no |
| Runtime dependencies of an exposed package | yes, `via <n>` |
| `programs`, `virtualisation`, `environment.systemPackages`, home-manager packages | never deduced |
| A service without a `package` option | not seen: declare it |
| The kernel | unchanged: urgent through KEV only |
| `virtualisation.oci-containers` images | counted (`[N images not scanned]`), not scanned |

A package declared not exposed is not exposed as a dependency either: the
correction wins over the closure. It stays exposed as the own package of
another exposed entry.

```nix
# tailscale → iproute2 → elfutils → curl: in the closure, never fed from the network.
tabularium.exposure.curl = {
  package = pkgs.curl;
  exposed = false;
  reason = "in the closure of tailscale through elfutils, not on its network path";
};
```

## Import the module

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    tabularium.url = "github:gfriloux/tabularium";
  };

  outputs = { nixpkgs, tabularium, ... }: {
    nixosConfigurations.skitarii = nixpkgs.lib.nixosSystem {
      modules = [ tabularium.nixosModules.default ./skitarii.nix ];
    };
  };
}
```

The module declares options and one assertion. It adds no package, file or
service: the toplevel does not change.

## Correct an exposure

Each entry needs `exposed` and a non-blank `reason`; evaluation fails without
either. `package` may be omitted when `services.<name>` has a `package`: the
entry takes it. A home-manager service needs `package`.

```nix
{ pkgs, ... }:
{
  # Deduced as exposed, but reachable from the internal network only.
  tabularium.exposure.postgresql = {
    exposed = false;
    reason = "listens on the internal network only";
  };

  # Not a `services` entry, but reachable.
  tabularium.exposure.relay = {
    package = pkgs.socat;
    exposed = true;
    reason = "forwards a public port";
  };
}
```

## When a correction takes effect

| Step | Command |
|---|---|
| 1. Commit on `main` | `git commit` |
| 2. Rescan | `tabularium cve skitarii` |
| 3. Recompute | `tabularium urgent` |

Corrections are read on `main` for every state (deployed, `main`, `update`);
no deploy is needed. The export records the commit in `exposure.corrections`.
Without the module on `main`, only deduced entries apply.

## What the commands show

```fish
tabularium urgent skitarii
```

```text
skitarii
  scanned  2026-12-15 09:12

urgent (1):
  9.8  CVE-2026-1  openssl 3.5.9  update  severity  via openssh
severe, not exposed (1):
  9.1  CVE-2026-2  curl 8.22.0  update
exploited, no fix (0):
exposure:
  openssh     exposed      deduced
  postgresql  not exposed  "listens on the internal network only"
containers: 6 images declared, not scanned
```

| Message | Meaning |
|---|---|
| `severe, not exposed: ? (exposure unknown, rescan: tabularium cve <host>)` | scan made before exposure existed; also when the exposure cannot be evaluated (a renamed option, a dirty record), where a rescan does not help |
| `severe, not exposed: ? (exposure incomplete)` | an exposed entry has no known dependency list, or an entry is malformed; severe CVEs stay urgent |
| `exposure: nothing exposed` | the deployed state exposes nothing |

`severe, not exposed` and images do not change the exit code of
`tabularium urgent`. `tabularium status <host>` shows the `severe, not exposed`
line; the overview shows the images marker.

## Limits

| Limit | Effect |
|---|---|
| Service without a `package` option | not seen; declare it with `package` |
| Service nested under another (`services.prometheus.exporters.<n>`, `services.redis.servers.<n>`) | not seen; declare it with `package` |
| Dependency whose name holds `-<digit>` | its name is read from the store path and may not match the scanner's |
| What a unit adds beside its package (wrappers, plugins, `path`) | not in the closure |
| Match by package name alone | two versions of a package cannot be told apart; errs towards exposed |
| `programs` and `virtualisation` | never deduced; declare them |
| Container images | counted, not scanned (next piece) |
| A correction applies to older states by name | a recent declaration can describe a service that was different then |
