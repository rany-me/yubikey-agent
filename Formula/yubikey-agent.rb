class YubikeyAgent < Formula
  desc "Seamless ssh-agent for YubiKeys and other PIV tokens"
  homepage "https://github.com/rany-me/yubikey-agent"
  license "BSD-3-Clause"
  head "https://github.com/rany-me/yubikey-agent.git", branch: "main"

  depends_on "go" => :build

  on_linux do
    depends_on "pcsc-lite"
  end

  def install
    system "go", "build", *std_go_args(ldflags: "-s -w")
  end

  post_install_steps do
    mkdir_p "run", base: :var
    mkdir_p "log", base: :var
  end

  service do
    run [opt_bin/"yubikey-agent", "-l", var/"run/yubikey-agent.sock"]
    keep_alive true
    log_path var/"log/yubikey-agent.log"
    error_log_path var/"log/yubikey-agent.log"
  end

  def caveats
    <<~EOS
      To use yubikey-agent as your SSH agent, add this to your shell profile:
        export SSH_AUTH_SOCK="#{var}/run/yubikey-agent.sock"
    EOS
  end

  test do
    socket = testpath/"yubikey-agent.sock"
    pid = spawn bin/"yubikey-agent", "-l", socket
    sleep 2
    assert_path_exists socket
  ensure
    Process.kill("TERM", pid) if pid
    Process.wait(pid) if pid
  end
end
