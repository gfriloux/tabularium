# src/jq/exposure.jq alone: store path names, and how corrections apply to
# what a configuration exposes.
{pkgs}: let
  h = "00000000000000000000000000000000";
  # Runs `filter` (with exposure.jq included) on `input`; it must print true.
  check = name: input: filter:
    pkgs.runCommand "tabularium-${name}" {
      nativeBuildInputs = [pkgs.jq];
      input = builtins.toJSON input;
      inherit filter;
    } ''
      printf '%s\n' "$input" >input.json
      jq -L ${../src/jq} "include \"exposure\"; $filter" input.json >result
      jq -e . result >/dev/null || { cat result >&2; exit 1; }
      touch $out
    '';
  entry = name: {
    inherit name;
    package = name;
    version = "1";
    outputs = ["/nix/store/${h}-${name}-1"];
  };
  entries = deduced: corrections: {
    inherit deduced corrections;
    containers = [];
  };
in {
  store_name_plain = check "store-name-plain" "/nix/store/${h}-openssl-3.5.9" ''store_name == {name: "openssl", version: "3.5.9"}'';
  store_name_output = check "store-name-output" "/nix/store/${h}-openssl-3.5.9-bin" ''store_name == {name: "openssl", version: "3.5.9"}'';
  store_name_getent = check "store-name-getent" "/nix/store/${h}-glibc-2.44-57-getent" ''store_name == {name: "glibc", version: "2.44-57"}'';
  store_name_no_version = check "store-name-no-version" "/nix/store/${h}-unit-sshd.service" ''store_name == {name: "unit-sshd.service", version: ""}'';
  store_name_dotted_name = check "store-name-dotted-name" "/nix/store/${h}-python3.13-requests-2.32.5" ''store_name == {name: "python3.13-requests", version: "2.32.5"}'';
  store_name_system = check "store-name-system" "/nix/store/${h}-nixos-system-skitarii-26.11.20261020.02c087f" ''store_name == {name: "nixos-system-skitarii", version: "26.11.20261020.02c087f"}'';

  entries_deduced = check "entries-deduced" (entries [(entry "openssh")] []) ''
    exposure_entries(.deduced; .corrections; [])
    == [{name: "openssh", package: "openssh", version: "1", outputs: ["/nix/store/${h}-openssh-1"],
         exposed: true, origin: "deduced", reason: null}]
  '';

  entries_corrected =
    check "entries-corrected" (entries [(entry "openssh")] [
      {
        name = "openssh";
        package = null;
        version = null;
        outputs = [];
        exposed = false;
        reason = "r";
      }
    ]) ''
      exposure_entries(.deduced; .corrections; [])
      == [{name: "openssh", package: "openssh", version: "1", outputs: ["/nix/store/${h}-openssh-1"],
           exposed: false, origin: "declared", reason: "r"}]
    '';

  entries_declared_only =
    check "entries-declared-only" (entries [(entry "openssh")] [
      ((entry "pg")
        // {
          package = "postgresql";
          exposed = true;
          reason = "r";
        })
    ]) ''
      exposure_entries(.deduced; .corrections; []) | map(.name) == ["openssh", "pg"]
      and (.[1] == {name: "pg", package: "postgresql", version: "1", outputs: ["/nix/store/${h}-pg-1"],
                    exposed: true, origin: "declared", reason: "r"})
    '';

  entries_without_package = check "entries-without-package" (entries [] [
    {
      name = "ghost";
      package = null;
      version = null;
      outputs = [];
      exposed = true;
      reason = "r";
    }
  ]) ''exposure_entries(.deduced; .corrections; []) == []'';

  entries_no_corrections = check "entries-no-corrections" (entries [(entry "openssh")] null) ''
    exposure_entries(.deduced; .corrections; []) | map([.name, .origin]) == [["openssh", "deduced"]]
  '';

  containers_exposed_by_default =
    check "containers-exposed-by-default" {
      deduced = [];
      corrections = [];
      containers = [
        {
          name = "web";
          image = "x";
          built = false;
        }
      ];
    } ''
      exposure_entries(.deduced; .corrections; .containers)
      == [{name: "web", kind: "container", exposed: true, origin: "deduced", reason: null}]
    '';

  container_corrected =
    check "container-corrected" {
      deduced = [];
      corrections = [
        {
          name = "web";
          exposed = false;
          reason = "internal";
          package = null;
          version = null;
          outputs = [];
        }
      ];
      containers = [
        {
          name = "web";
          image = "x";
          built = false;
        }
      ];
    } ''
      exposure_entries(.deduced; .corrections; .containers)
      == [{name: "web", kind: "container", exposed: false, origin: "declared", reason: "internal"}]
    '';

  service_and_container_same_name =
    check "service-and-container-same-name" {
      deduced = [(entry "web")];
      corrections = [
        {
          name = "web";
          exposed = false;
          reason = "internal";
          package = null;
          version = null;
          outputs = [];
        }
      ];
      containers = [
        {
          name = "web";
          image = "x";
          built = false;
        }
      ];
    } ''
      exposure_entries(.deduced; .corrections; .containers) as $e
      | ($e | length) == 2 and all($e[]; .exposed == false and .origin == "declared")
        and ($e | map(.kind // "")) == ["", "container"]
    '';

  lines_kind_column =
    check "lines-kind-column" {
      entries = [
        {
          name = "web";
          package = "web";
          exposed = true;
          origin = "deduced";
          reason = null;
        }
        {
          name = "web";
          kind = "container";
          exposed = true;
          origin = "deduced";
          reason = null;
        }
      ];
    } ''
      [exposure_lines] == ["exposure:", "  web  exposed  deduced", "  web  exposed  deduced  container"]
    '';

  exposure_lines =
    check "exposure-lines" {
      entries = [
        {
          name = "openssh";
          package = "openssh";
          exposed = true;
          origin = "deduced";
          reason = null;
        }
        {
          name = "postgresql";
          package = "postgresql";
          exposed = false;
          origin = "declared";
          reason = builtins.fromJSON ''"internal\u001bonly"'';
        }
      ];
    } ''
      [exposure_lines] == ["exposure:",
                           "  openssh     exposed      deduced",
                           "  postgresql  not exposed  \"internal?only\""]
    '';
}
