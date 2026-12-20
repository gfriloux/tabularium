# What a configuration exposes: pure cases on fake configs, then a few real
# NixOS evaluations for what fakes cannot pin (option locations, the module).
{pkgs}: let
  exposure = import ../src/exposure.nix;

  # An option `enable` defined in `file`, declared in `decl`.
  opt = decl: file: {
    _type = "option";
    declarations = [decl];
    definitionsWithLocations = [
      {
        inherit file;
        value = true;
      }
    ];
  };
  svc = pname: version: {
    enable = true;
    package = {
      inherit pname version;
      outputs = ["out"];
      out.outPath = "/nix/store/x-${pname}-${version}";
    };
  };
  entry = name: version: {
    inherit name version;
    package = name;
    outputs = ["/nix/store/x-${name}-${version}"];
  };

  # Compares the JSON of `got` with the expected value.
  check = name: got: expected:
    pkgs.runCommand "tabularium-${name}" {
      got = builtins.toJSON got;
      want = builtins.toJSON expected;
    } ''
      [ "$got" = "$want" ] || { echo "got:  $got" >&2; echo "want: $want" >&2; exit 1; }
      touch $out
    '';
  deduced = system: (exposure system).deduced;

  nixos = modules:
    import (pkgs.path + "/nixos/lib/eval-config.nix") {
      system = pkgs.stdenv.hostPlatform.system;
      modules =
        [
          {
            boot.isContainer = true;
            system.stateVersion = "26.11";
          }
        ]
        ++ modules;
    };
  openssh = {services.openssh.enable = true;};
  module = ../src/module.nix;
  plain = nixos [openssh];
  withModule = nixos [openssh module];
  corrected = nixos [
    openssh
    module
    {
      tabularium.exposure = {
        openssh = {
          exposed = false;
          reason = "tailscale only";
        };
        nothing = {
          exposed = true;
          reason = "r";
        };
      };
    }
  ];
  digest = builtins.concatStringsSep "" (builtins.genList (_: "a") 64);
  withContainers = extra:
    nixos ([
        module
        {
          virtualisation.oci-containers.containers = {
            web.image = "example.org/web:1.0@sha256:${digest}";
            built = {
              image = "local/built";
              imageFile = pkgs.hello;
            };
          };
        }
      ]
      ++ extra);
  correction = {
    tabularium.exposure.web = {
      exposed = false;
      reason = "internal";
    };
  };
in {
  exposure-deduced = check "exposure-deduced" (deduced {
    config.services.tailscale = svc "tailscale" "1.104.5";
    options.services.tailscale.enable = opt "/m/tailscale.nix" "/owner/host.nix";
  }) [(entry "tailscale" "1.104.5")];

  exposure-self-enabled = check "exposure-self-enabled" (deduced {
    config.services = {
      nscd = svc "glibc" "2.42";
      lvm = svc "lvm2" "2.03.35";
    };
    options.services = {
      nscd.enable = (opt "/m/nscd.nix" "/m/nscd.nix") // {definitionsWithLocations = [];};
      lvm.enable = opt "/m/lvm.nix" "/m/lvm.nix";
    };
  }) [];

  exposure-by-another-module = check "exposure-by-another-module" (deduced {
    config.services.nginx = svc "nginx" "1.29.3";
    options.services.nginx.enable = opt "/m/nginx.nix" "/m/app.nix";
  }) [(entry "nginx" "1.29.3")];

  exposure-not-services = check "exposure-not-services" (deduced {
    config = {
      programs.fish = svc "fish" "4.1.2";
      virtualisation.docker = svc "docker" "28.5.1";
      environment.systemPackages = [
        {
          pname = "git";
          version = "2.51.0";
        }
      ];
    };
    options = {};
  }) [];

  exposure-home-manager = check "exposure-home-manager" (deduced {
    config.home-manager.users.kuri.services.syncthing = svc "syncthing" "2.0.10";
    options = {};
  }) [(entry "syncthing" "2.0.10")];

  exposure-bad-package = check "exposure-bad-package" (deduced {
    config.services = {
      nopkg = {
        enable = true;
        package = null;
      };
      throws = {
        enable = true;
        package = throw "y";
      };
      x.enable = abort "Renaming error";
      tailscale = svc "tailscale" "1.104.5";
    };
    options.services = {
      nopkg.enable = opt "/m/nopkg.nix" "/owner/host.nix";
      throws.enable = opt "/m/throws.nix" "/owner/host.nix";
      x.enable.visible = false;
      tailscale.enable = opt "/m/tailscale.nix" "/owner/host.nix";
    };
  }) [(entry "tailscale" "1.104.5")];

  exposure-no-options = check "exposure-no-options" (deduced {
    config.services.tailscale = svc "tailscale" "1.104.5";
  }) [(entry "tailscale" "1.104.5")];

  exposure-corrections =
    check "exposure-corrections"
    (exposure {
      config.tabularium.exposure = {
        openssh = {
          package = null;
          exposed = false;
          reason = "tailscale only";
        };
        pg = {
          inherit (svc "postgresql" "18.1") package;
          exposed = true;
          reason = "r";
        };
      };
    }).corrections [
      {
        name = "openssh";
        package = null;
        version = null;
        outputs = [];
        exposed = false;
        reason = "tailscale only";
      }
      ((entry "postgresql" "18.1")
        // {
          name = "pg";
          exposed = true;
          reason = "r";
        })
    ];

  # Without `package`, the facts of services.<name>.package.
  exposure-correction-service-package =
    check "exposure-correction-service-package"
    (exposure {
      config = {
        services.nscd = svc "glibc" "2.42";
        tabularium.exposure.nscd = {
          package = null;
          exposed = true;
          reason = "r";
        };
      };
    }).corrections [
      ((entry "glibc" "2.42")
        // {
          name = "nscd";
          exposed = true;
          reason = "r";
        })
    ];

  # A renamed service is never read: no facts, the correction keeps no package.
  exposure-correction-renamed =
    check "exposure-correction-renamed"
    (map (c: c.package)
      (exposure {
        config = {
          services.old = {
            enable = true;
            package = abort "Renaming error";
          };
          tabularium.exposure.old = {
            package = null;
            exposed = true;
            reason = "r";
          };
        };
        options.services.old.enable.visible = false;
      }).corrections) [null];

  exposure-no-module = check "exposure-no-module" (exposure {config = {};}).corrections [];

  exposure-images = check "exposure-images" [
    (exposure {
      config.virtualisation.oci-containers.containers = {
        a = {};
        b = {};
      };
    }).images
    (exposure {config = {};}).images
  ] [2 0];

  exposure-nixos-deduced =
    check "exposure-nixos-deduced" (let
      d = deduced {inherit (plain) config options;};
      names = map (e: e.name) d;
    in {
      openssh = builtins.elem "openssh" names;
      nscd = builtins.elem "nscd" names;
      outputs = builtins.any (e: e.name == "openssh" && e.outputs != []) d;
    }) {
      openssh = true;
      nscd = false;
      outputs = true;
    };

  exposure-module-inert =
    check "exposure-module-inert"
    (plain.config.system.build.toplevel.drvPath == withModule.config.system.build.toplevel.drvPath)
    true;

  # One valid entry leaves the toplevel unchanged.
  exposure-module-inert-entry =
    check "exposure-module-inert-entry"
    (plain.config.system.build.toplevel.drvPath
      == (nixos [
        openssh
        module
        {
          tabularium.exposure.openssh = {
            exposed = false;
            reason = "tailscale only";
          };
        }
      ])
      .config
      .system
      .build
      .toplevel
      .drvPath)
    true;

  # An entry without `reason` (or without `exposed`) fails the build, even beside a valid one.
  exposure-module-missing =
    check "exposure-module-missing"
    (map (bad:
      (builtins.tryEval
        (nixos [
          openssh
          module
          {
            tabularium.exposure = {
              openssh = {
                exposed = false;
                reason = "tailscale only";
              };
              x = bad;
            };
          }
        ])
        .config
        .system
        .build
        .toplevel
        .drvPath)
      .success) [
      {
        package = pkgs.hello;
        exposed = false;
      }
      {
        package = pkgs.hello;
        reason = "r";
      }
    ])
    [false false];

  exposure-module-reason =
    check "exposure-module-reason"
    (builtins.tryEval
      (nixos [
        module
        {
          tabularium.exposure.openssh = {
            exposed = false;
            reason = "";
          };
        }
      ])
    .config
    .tabularium
    .exposure
    .openssh
    .reason)
  .success
    false;

  exposure-module-package =
    check "exposure-module-package"
    (builtins.any (a: !a.assertion && builtins.match ".*nothing.*" a.message != null) corrected.config.assertions)
    true;

  exposure-module-correction = check "exposure-module-correction" (map (c: {inherit (c) name package exposed reason;} // {outputs = c.outputs != [];}) (builtins.filter (c: c.name == "openssh") (exposure {inherit (corrected) config options;}).corrections)) [
    {
      name = "openssh";
      package = "openssh";
      outputs = true;
      exposed = false;
      reason = "tailscale only";
    }
  ];

  # The declared containers, read from a real NixOS evaluation.
  exposure-containers-listed =
    check "exposure-containers-listed" (let
      e = exposure {inherit (withContainers []) config options;};
    in {
      inherit (e) containers images;
    }) {
      containers = [
        {
          name = "built";
          image = "local/built";
          built = true;
        }
        {
          name = "web";
          image = "example.org/web:1.0@sha256:${digest}";
          built = false;
        }
      ];
      images = 2;
    };

  # hostPlatform set, or unset (legacy `system` argument): both give the platform.
  exposure-platform-read = check "exposure-platform-read" (let
    s = nixos [{nixpkgs.hostPlatform = "x86_64-linux";}];
  in [
    (exposure s).platform
    (exposure plain).platform
  ]) ["x86_64-linux" "x86_64-linux"];

  exposure-no-containers = check "exposure-no-containers" [
    (exposure {inherit (plain) config options;}).containers
    (exposure {config = {};}).containers
  ] [[] []];

  # A correction may name a container instead of a service.
  exposure-correction-on-container =
    check "exposure-correction-on-container" (let
      s = withContainers [correction];
      c = builtins.head (exposure {inherit (s) config options;}).corrections;
    in {
      toplevel = (builtins.tryEval s.config.system.build.toplevel.drvPath).success;
      inherit (c) name exposed reason package;
    }) {
      toplevel = true;
      name = "web";
      exposed = false;
      reason = "internal";
      package = null;
    };

  exposure-correction-on-nothing = check "exposure-correction-on-nothing" (let
    s = nixos [module correction];
  in
    map (a: a.message) (builtins.filter (a: !a.assertion) s.config.assertions)) [
    "tabularium.exposure.web: set `package`, services.web has none and no container is named web"
  ];
}
