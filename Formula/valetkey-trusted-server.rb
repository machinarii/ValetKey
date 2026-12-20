# ValetKey trusted server client. Install: brew tap machinarii/valetkey https://github.com/machinarii/ValetKey
#                                  brew trust machinarii/valetkey
#                                  brew install valetkey-trusted-server
# Release: bump the tag in all three formulas to the new VERSION and push the tag.
class ValetkeyTrustedServer < Formula
  desc "ValetKey client for a trusted server whose application needs the key itself"
  homepage "https://github.com/machinarii/valetkey"
  url "https://github.com/machinarii/valetkey.git", tag: "v0.9.0"
  license "MIT"
  head "https://github.com/machinarii/valetkey.git", branch: "main"

  conflicts_with "valetkey-agent", because: "one machine has one ValetKey role"
  conflicts_with "valetkey-approver", because: "one machine has one ValetKey role"

  def install
    bin.install "client/broker" => "valetkey-broker"
    bin.install_symlink bin/"valetkey-broker" => "valetkey"  # the same command; `valetkey update` says how to update
    bin.install "client/vault"  # fnox calls it by this name
    bin.install "broker/tools/fnox-to-broker.py" => "valetkey-fnox-to-broker"
    (share/"valetkey").install "agents/credential-rules.md"
    (share/"valetkey").install "client/ssh"
  end

  def caveats
    <<~EOS
      Needs python3 3.9 or newer on PATH (macOS and most Linux systems have it).
      Point it at your broker once (names only, never a key):
        valetkey-broker set-url https://valetkey-broker.<tailnet>.ts.net
      Projects pull keys through fnox's vault provider: install fnox (https://fnox.jdx.dev).
      List this machine in the broker's trusted_value_nodes; never run agents on it.
    EOS
  end

  test do
    assert_equal version.to_s, shell_output("#{bin}/valetkey-broker version").strip unless build.head?
    assert_match "usage: valetkey ssh", shell_output("#{bin}/valetkey ssh --help")
    assert_match "Machine boundaries", shell_output("#{bin}/valetkey-broker guide")
  end
end
