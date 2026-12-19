# What a state exposes: the facts of src/exposure.nix with the owner's
# corrections applied, and the names of store paths.

include "text";

# {name, version} of a store path, split as builtins.parseDrvName does; one
# trailing output name (-bin, -dev…) is dropped from the version.
def store_name:
  sub("^.*/"; "") | .[33:]
  | (capture("^(?<name>.*?)-(?<version>[0-9].*)$") // {name: ., version: ""})
  | .version |= sub("-(bin|dev|lib|out|man|doc|info|static|debug|getent|devdoc)$"; "");

# Deduced entries, overridden by the correction of the same name; corrections
# naming no deduced entry are kept when they name a package.
def exposure_entries($deduced; $corrections):
  ($corrections // []) as $c
  | [$deduced[] | . as $d
      | ([$c[] | select(.name == $d.name)] | first) as $k
      | if $k == null then $d + {exposed: true, origin: "deduced", reason: null}
        else $d + {exposed: $k.exposed, origin: "declared", reason: $k.reason} end]
    + [$c[] | . as $k | select(.package != null and ([$deduced[] | select(.name == $k.name)] == []))
       | {name, package, version, outputs, exposed, origin: "declared", reason}]
  | sort_by(.name);

# Input: an exposure object (only name, exposed, origin and reason of each entry are read).
def exposure_lines:
  if .entries == [] then "exposure: nothing exposed"
  else
    "exposure:",
    ([.entries[] | [.name, (if .exposed == true then "exposed" else "not exposed" end),
                    (if .origin == "deduced" then "deduced" else "\"\(.reason // "" | clean)\"" end)]]
     | table | "  " + .)
  end;
