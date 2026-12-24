# Exposition

Une CVE de sévérité 9 ou plus n'est urgente que si le paquet est exposé sur
l'hôte. Une CVE listée dans CISA KEV est urgente quelle que soit l'exposition.
Une CVE sévère sur un paquet non exposé est comptée et listée à part
(`severe, not exposed`), jamais écartée.

## Ce qui est déduit

| Source | Exposé |
|---|---|
| `services.<n>` activé par la configuration, avec une option `package` | oui, étiquette `<n>` |
| `home-manager.users.<u>.services.<n>`, même règle | oui |
| `services.<n>` que NixOS active de lui-même (`nscd`) | non |
| Dépendances d'exécution d'un paquet exposé | oui, `via <n>` |
| `programs`, `virtualisation`, `environment.systemPackages`, paquets home-manager | jamais déduits |
| Un service sans option `package` | pas vu : le déclarer |
| Le noyau | inchangé : urgent par KEV seulement |
| Conteneurs de `virtualisation.oci-containers` | oui, étiquette = nom du conteneur, `container` dans le tableau ; scannés, voir [images.md](images.md) |

Un paquet déclaré non exposé ne l'est pas non plus comme dépendance : la
correction l'emporte sur la closure. Il reste exposé en tant que paquet propre
d'une autre entrée exposée.

```nix
# tailscale → iproute2 → elfutils → curl : dans la closure, jamais alimenté depuis le réseau.
tabularium.exposure.curl = {
  package = pkgs.curl;
  exposed = false;
  reason = "in the closure of tailscale through elfutils, not on its network path";
};
```

## Importer le module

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

Le module déclare des options et une assertion. Il n'ajoute ni paquet, ni
fichier, ni service : le toplevel ne change pas.

## Corriger une exposition

Chaque entrée exige `exposed` et une `reason` non vide ; sans l'un des deux,
l'évaluation échoue. `package` peut être omis quand `services.<name>` a un
`package` : l'entrée le reprend. Un service home-manager exige `package`.

```nix
{ pkgs, ... }:
{
  # Déduit comme exposé, mais joignable depuis le réseau interne seulement.
  tabularium.exposure.postgresql = {
    exposed = false;
    reason = "listens on the internal network only";
  };

  # Pas une entrée de `services`, mais joignable.
  tabularium.exposure.relay = {
    package = pkgs.socat;
    exposed = true;
    reason = "forwards a public port";
  };
}
```

## Conteneurs

| Règle | |
|---|---|
| Un conteneur déclaré (`virtualisation.oci-containers`) | exposé par défaut, ni `package` ni closure |
| Même option | `tabularium.exposure.<container name>`, `exposed` et `reason`, `package` inutile |
| Service et conteneur de même nom | une seule correction pour les deux |
| Correspondance avec une CVE d'image | par nom de conteneur ; une correction de paquet n'atteint jamais une image |
| Exposition inconnue | jugé exposé |

```nix
tabularium.exposure.redis = {
  exposed = false;
  reason = "no published port, reached by the application only";
};
```

Scan, comparaison et règle : [images.md](images.md).

## Quand une correction prend effet

| Étape | Commande |
|---|---|
| 1. Commiter sur `main` | `git commit` |
| 2. Rescanner | `tabularium cve skitarii` |
| 3. Recalculer | `tabularium urgent` |

Les corrections sont lues sur `main` pour chaque état (déployé, `main`,
`update`) ; aucun déploiement n'est nécessaire. L'export note le commit dans
`exposure.corrections`. Sans le module sur `main`, seules les entrées déduites
s'appliquent.

## Ce que montrent les commandes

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
  traefik     exposed      deduced  container
containers: 6 images, 5 scanned, 1 not scanned (db: registry unreadable)
```

| Message | Signification |
|---|---|
| `severe, not exposed: ? (exposure unknown, rescan: tabularium cve <host>)` | scan fait avant que l'exposition existe ; aussi quand l'exposition ne peut pas être évaluée (une option renommée, un enregistrement dirty), auquel cas rescanner n'aide pas |
| `severe, not exposed: ? (exposure incomplete)` | une entrée exposée n'a pas de liste de dépendances connue, ou une entrée est mal formée ; les CVE sévères restent urgentes |
| `exposure: nothing exposed` | l'état déployé n'expose rien |

`severe, not exposed` et `severe, no image fix` ne changent pas le code de
sortie de `tabularium urgent` ; les images non scannées non plus.
`tabularium status <host>` affiche les deux lignes ; la vue d'ensemble affiche
le marqueur des images.

## Limites

| Limite | Effet |
|---|---|
| Service sans option `package` | pas vu ; le déclarer avec `package` |
| Service imbriqué sous un autre (`services.prometheus.exporters.<n>`, `services.redis.servers.<n>`) | pas vu ; le déclarer avec `package` |
| Dépendance dont le nom contient `-<digit>` | son nom est lu dans le chemin du store et peut différer de celui du scanner |
| Ce qu'une unité ajoute à côté de son paquet (wrappers, plugins, `path`) | hors de la closure |
| Correspondance par le seul nom du paquet | deux versions d'un paquet ne se distinguent pas ; penche vers exposé |
| `programs` et `virtualisation` | jamais déduits ; les déclarer |
| Ports des conteneurs | pas lus : un conteneur est exposé tant qu'il n'est pas déclaré autrement |
| Une correction s'applique aux états plus anciens par le nom | une déclaration récente peut décrire un service qui était différent à l'époque |
