{
  description = "engram: an MCP server that gives coding agents a memory backed by a vault of markdown notes";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      version = "0.1.0";
    in
    {
      packages = forAllSystems (pkgs: {
        engram = (pkgs.buildGoModule.override { go = pkgs.go_1_26; }) {
          pname = "engram";
          inherit version;
          src = self;
          vendorHash = "sha256-Eu+FwNSw+y/q8WiziSH3lVYy/8sH6ZrJDrqQ1qHA/hw=";
          env.CGO_ENABLED = "0";
          ldflags = [
            "-s"
            "-w"
            "-X github.com/noaahh/engram/internal/version.Version=${version}"
          ];
          # The gitsync tests drive a real git.
          nativeCheckInputs = [ pkgs.git ];
          meta = {
            description = "MCP memory server for coding agents, backed by a markdown vault and qmd";
            homepage = "https://github.com/noaahh/engram";
            license = pkgs.lib.licenses.mit;
            mainProgram = "engram";
          };
        };
        default = self.packages.${pkgs.stdenv.hostPlatform.system}.engram;
      });

      checks = forAllSystems (pkgs: {
        engram = self.packages.${pkgs.stdenv.hostPlatform.system}.engram;
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = [
            pkgs.go_1_26
            pkgs.gopls
            pkgs.git
          ];
        };
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
