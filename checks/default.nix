{
  pkgs,
  tabularium,
  tabulariumWeb,
  seals,
  src,
}:
{
  web_crate = tabulariumWeb;
  nix = seals.nix src;
  gitleaks = seals.gitleaks src;
  markdown = seals.markdown {
    path = src;
    args = "-d MD013,MD033";
  };
}
// import ../tests/cli.nix {inherit pkgs tabularium;}
// import ../tests/record.nix {inherit pkgs;}
// import ../tests/last.nix {inherit pkgs;}
// import ../tests/store-key.nix {inherit pkgs;}
// import ../tests/freshness.nix {inherit pkgs;}
// import ../tests/sbom.nix {inherit pkgs;}
// import ../tests/important.nix {inherit pkgs;}
// import ../tests/exposure.nix {inherit pkgs;}
// import ../tests/exposure-jq.nix {inherit pkgs;}
// import ../tests/images-jq.nix {inherit pkgs;}
// import ../tests/vex-jq.nix {inherit pkgs;}
// import ../tests/events-jq.nix {inherit pkgs;}
// import ../tests/cve-diff.nix {inherit pkgs;}
// import ../tests/urgency-rule.nix {inherit pkgs;}
// import ../tests/cve.nix {inherit pkgs;}
// import ../tests/status.nix {inherit pkgs;}
// import ../tests/urgent.nix {inherit pkgs;}
// import ../tests/except.nix {inherit pkgs;}
// import ../tests/notify.nix {inherit pkgs;}
// import ../tests/web.nix {inherit pkgs tabularium;}
