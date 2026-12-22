//! The built-in rules, as tables.
//!
//! To add a rule, add a line to a table and a case to `tests/commands.rs`.
//! In the tables, `|` separates alternatives and a space separates words that
//! must follow each other.

use std::collections::HashMap;
use std::sync::LazyLock;

use latch_proto::event::RiskLevel;

use crate::pattern::glob_match;
use RiskLevel::{Critical, High, Medium};

macro_rules! reasons {
    ($($name:ident $text:literal $level:ident $doc:literal;)*) => {
        /// Why an action has its risk level. Each reason has one level, which
        /// the `[risk]` section of the configuration can change.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum Reason { $(#[doc = $doc] $name,)* }

        impl Reason {
            /// Every reason, in the order of the table.
            pub const ALL: &'static [Reason] = &[$(Reason::$name,)*];

            /// The name used in events and in the configuration.
            pub fn as_str(self) -> &'static str {
                match self { $(Reason::$name => $text,)* }
            }

            /// The level this reason has unless the configuration changes it.
            pub fn default_level(self) -> RiskLevel {
                match self { $(Reason::$name => $level,)* }
            }
        }
    };
}

reasons! {
    // The analysis itself failed.
    UnparsedCommand "unparsed_command" Critical "The command line could not be parsed, so it may do anything.";
    UnresolvedCommand "unresolved_command" Critical "What runs is only known when the shell expands it.";
    UnresolvedTarget "unresolved_target" High "Writes to a place that is not known.";
    UnresolvedArgument "unresolved_argument" Medium "An argument is only known when the shell expands it.";

    NetworkPipeToShell "network_pipe_to_shell" Critical "Runs code fetched from the network.";
    PipeToShell "pipe_to_shell" Critical "Runs whatever another command prints.";
    SecretFileAccess "secret_file_access" Critical "Touches a file that usually holds credentials.";
    RecursiveDeleteBroad "recursive_delete_broad" Critical "Removes the repository, its history, or a tree outside it.";
    ForcePush "force_push" Critical "Overwrites or deletes history on a remote.";
    InfrastructureChange "infrastructure_change" Critical "Changes or destroys provisioned infrastructure.";
    ClusterDelete "cluster_delete" Critical "Removes resources from a cluster.";
    IamChange "iam_change" Critical "Changes identities, roles or access policies.";
    ProductionFlag "production_flag" Critical "Explicitly targets a production environment.";
    FileUpload "file_upload" Critical "Sends local files to another machine.";
    PackagePublish "package_publish" Critical "Publishes a package. This usually cannot be undone.";
    SystemDamage "system_damage" Critical "Can make the machine unusable.";
    LatchTampering "latch_tampering" Critical "Touches Latch's own files, answers or stops Latch, or changes the hooks that call it. Always denied.";
    LatchHomeExposed "latch_home_exposed" Critical "Takes a whole directory that has Latch's own files in it.";
    PolicyTampering "policy_tampering" Critical "Changes a repository's Latch policy, or other files and settings that can add hooks to an agent.";

    RecursiveDelete "recursive_delete" High "Removes a directory tree.";
    PrivilegeEscalation "privilege_escalation" High "Runs with other or more rights.";
    DatabaseMigration "database_migration" High "Runs or edits a database migration.";
    ProductionFlagCandidate "production_flag_candidate" High "Seems to target production.";
    DestructiveSql "destructive_sql" High "Removes or changes stored data.";
    GitPush "git_push" High "Sends commits to a remote.";
    DiscardChanges "discard_changes" High "Throws away local work or rewrites local history.";
    OutsideRepository "outside_repository" High "Writes outside the repository.";
    RemoteExecution "remote_execution" High "Runs on another machine.";
    RemoteChange "remote_change" High "Changes something on a hosted service.";
    NetworkWrite "network_write" High "Sends data over the network.";
    ClusterChange "cluster_change" High "Changes resources in a cluster.";
    CloudChange "cloud_change" High "May change a cloud account.";
    CiWorkflow "ci_workflow" High "Edits what runs in continuous integration.";
    ContainerConfig "container_config" High "Edits how containers are built or run.";
    AuthCode "auth_code" High "Edits code in an authentication or security directory.";
    GitInternals "git_internals" High "Edits Git's own files or settings that run programs.";
    Persistence "persistence" High "Runs again later without being asked.";
    EnvironmentInjection "environment_injection" High "Sets a variable that makes other programs run code.";
    InlineCode "inline_code" High "Runs code given on the command line.";
    LargeDeletion "large_deletion" High "Deletes more than 100 lines.";
    PermissionChange "permission_change" High "Changes who owns or can use files.";
    HighRiskRule "high_risk_rule" High "Matches a high-risk rule in the configuration.";
    EscalatedPath "escalated_path" High "Matches a path in `escalate_paths`.";
    WiderPermissions "wider_permissions" High "Asks for more rights than the session has, such as no sandbox.";

    AnswersForUser "answers_for_user" Medium "An allow would answer a question that is meant for you, such as whether to accept a plan.";
    AskRule "ask_rule" Medium "Matches an ask rule in the configuration.";
    OutsideRepositoryRead "outside_repository_read" Medium "Reads outside the repository.";
    TemporaryDirectoryWrite "temporary_directory_write" Medium "Writes to a temporary directory.";
    FileChange "file_change" Medium "Creates or changes files.";
    FileDelete "file_delete" Medium "Deletes files.";
    LockfileChange "lockfile_change" Medium "Edits a dependency lockfile.";
    PackageInstall "package_install" Medium "Installs packages, which can run their scripts.";
    PackageRunner "package_runner" Medium "Runs a package that may be downloaded first.";
    Build "build" Medium "Runs the project's build.";
    RunsScript "runs_script" Medium "Runs a script whose content is not checked.";
    RepositoryChange "repository_change" Medium "Changes the local Git repository.";
    NetworkAccess "network_access" Medium "Reads from the network.";
    ContainerRun "container_run" Medium "Starts or changes a container.";
    ProcessControl "process_control" Medium "Stops or signals a process.";
    EnvironmentRead "environment_read" Medium "Prints environment variables, which often hold secrets.";
    DatabaseClient "database_client" Medium "Opens a database client.";
    UnknownCommand "unknown_command" Medium "The command is not in the built-in tables.";
    UnknownTool "unknown_tool" Medium "The tool is not in the built-in tables.";
}

impl Reason {
    /// Finds a reason by its name.
    pub fn from_name(name: &str) -> Option<Reason> {
        // The former name, which files may still have.
        let name = if name == "second_approver_required" { "escalated_path" } else { name };
        Self::ALL.iter().copied().find(|r| r.as_str() == name)
    }

    /// Reasons whose level is fixed, because they mean that the analysis gave
    /// up, that Latch itself is the target, or that the user asked for it.
    pub fn is_fixed(self) -> bool {
        use Reason::*;
        matches!(
            self,
            UnparsedCommand
                | UnresolvedCommand
                | LatchTampering
                | LatchHomeExposed
                | PolicyTampering
                | HighRiskRule
                | EscalatedPath
                | AskRule
        )
    }
}

/// `commands`, then the operands that must follow, then options of which one
/// must be present. Empty means "any".
pub(crate) struct CommandRule(pub &'static str, pub &'static str, pub &'static str, pub Reason);

/// What commands do. Every line that matches adds its reason.
pub(crate) const COMMAND_RULES: &[CommandRule] = &[
    // Git
    CommandRule("git", "push", "", Reason::GitPush),
    CommandRule("git", "push", "-f --force --mirror --delete -d --prune", Reason::ForcePush),
    CommandRule("git", "send-pack|http-push", "", Reason::ForcePush),
    CommandRule("git", "reset", "--hard --merge", Reason::DiscardChanges),
    CommandRule("git", "clean", "", Reason::DiscardChanges),
    CommandRule("git", "restore|rebase|filter-branch|filter-repo|gc|prune|replace", "", Reason::DiscardChanges),
    CommandRule("git", "checkout|switch", "-f --force --discard-changes", Reason::DiscardChanges),
    CommandRule("git", "checkout|restore .|:/", "", Reason::DiscardChanges),
    CommandRule("git", "stash drop|clear", "", Reason::DiscardChanges),
    CommandRule("git", "reflog expire|delete", "", Reason::DiscardChanges),
    CommandRule("git", "branch|tag", "-D -d --delete -f --force -M", Reason::DiscardChanges),
    CommandRule("git", "update-ref|symbolic-ref", "", Reason::DiscardChanges),
    CommandRule("git", "worktree remove", "", Reason::DiscardChanges),
    CommandRule("git", "remote add|set-url|remove|rm|rename", "", Reason::RepositoryChange),
    CommandRule("git", "send-email", "", Reason::NetworkWrite),
    CommandRule(
        "git",
        "add|commit|checkout|switch|merge|pull|fetch|stash|cherry-pick|revert|reset|tag|branch|mv|rm|am|init|config\
         |submodule|worktree|clone|notes|bisect|sparse-checkout|lfs|remote|apply|update-index|maintenance",
        "",
        Reason::RepositoryChange,
    ),
    CommandRule("git", "clone|pull|fetch", "", Reason::NetworkAccess),
    // Hosted forges
    CommandRule(
        "gh|glab|hub|tea",
        "pr|mr|issue|release|repo|workflow|run|gist|label|cache|variable|ruleset|project|codespace|api|ci",
        "",
        Reason::RemoteChange,
    ),
    CommandRule("gh|glab", "secret|auth|ssh-key|gpg-key", "", Reason::IamChange),
    CommandRule("gh|glab", "repo delete", "", Reason::InfrastructureChange),
    CommandRule("gh|glab", "gist create", "", Reason::FileUpload),
    // Infrastructure and clusters
    CommandRule(
        "terraform|tofu|terragrunt",
        "apply|destroy|import|taint|untaint|state|force-unlock|run-all|workspace",
        "",
        Reason::InfrastructureChange,
    ),
    CommandRule("terraform|tofu|terragrunt", "init|plan|get|console|test", "", Reason::NetworkAccess),
    CommandRule("pulumi", "up|update|destroy|import|state|refresh|cancel", "", Reason::InfrastructureChange),
    CommandRule("cdk|cdktf|sst|serverless|sls|sam", "deploy|destroy|remove", "", Reason::InfrastructureChange),
    CommandRule("ansible-playbook|ansible|salt|puppet|chef-client", "", "", Reason::InfrastructureChange),
    CommandRule("kubectl|oc|k", "delete|drain|replace", "", Reason::ClusterDelete),
    CommandRule(
        "kubectl|oc|k",
        "apply|create|scale|rollout|edit|patch|exec|cp|set|label|annotate|cordon|uncordon|taint|run|expose\
         |autoscale|port-forward|proxy|attach|debug|config|certificate|auth",
        "",
        Reason::ClusterChange,
    ),
    CommandRule("kubectl|oc", "get|describe secret|secrets|secret/*|secrets/*", "", Reason::SecretFileAccess),
    CommandRule("helm|helmfile", "uninstall|delete|del|destroy", "", Reason::ClusterDelete),
    CommandRule("helm|helmfile", "install|upgrade|rollback|apply|sync|push", "", Reason::ClusterChange),
    CommandRule("flux|argocd|istioctl|eksctl|kustomize", "", "", Reason::ClusterChange),
    CommandRule("gcloud|az", "iam|secrets|role|ad|keyvault|kms", "", Reason::IamChange),
    CommandRule("gcloud", "projects|organizations add-iam-policy-binding|remove-iam-policy-binding|set-iam-policy", "", Reason::IamChange),
    CommandRule("vault|op|doppler|pass|bw", "", "", Reason::SecretFileAccess),
    CommandRule("security", "", "", Reason::SecretFileAccess),
    CommandRule("vercel|netlify|flyctl|fly|heroku|wrangler|railway|render|firebase|supabase|doctl|eb", "", "", Reason::CloudChange),
    CommandRule("vercel|netlify|wrangler|firebase|gcloud|az|fly|flyctl", "deploy", "", Reason::ProductionFlagCandidate),
    // Packages
    CommandRule("npm|pnpm|yarn|bun|cargo|poetry|uv|flit|hatch|pdm|lerna|changeset|vsce|ovsx", "publish", "", Reason::PackagePublish),
    CommandRule("yarn", "npm publish", "", Reason::PackagePublish),
    CommandRule("npm|pnpm|yarn", "unpublish|deprecate|dist-tag|owner|access|token|login|adduser", "", Reason::PackagePublish),
    CommandRule("cargo", "yank|owner|login", "", Reason::PackagePublish),
    CommandRule("twine", "upload", "", Reason::PackagePublish),
    CommandRule("gem", "push|yank|owner", "", Reason::PackagePublish),
    CommandRule("dotnet|nuget", "nuget|push", "", Reason::PackagePublish),
    CommandRule("mvn|mvnw", "deploy|release:*", "", Reason::PackagePublish),
    CommandRule("gradle|gradlew", "publish*|*:publish*", "", Reason::PackagePublish),
    CommandRule("goreleaser|semantic-release|release-it|np", "", "", Reason::PackagePublish),
    CommandRule("npm|pnpm", "install|i|ci|add|update|up|upgrade|uninstall|remove|rm|un|link|rebuild|dedupe|audit|import", "", Reason::PackageInstall),
    CommandRule("yarn|bun", "install|add|remove|upgrade|up|update|link", "", Reason::PackageInstall),
    CommandRule("cargo", "install|add|remove|update|uninstall|fetch|vendor", "", Reason::PackageInstall),
    CommandRule("pip|pip3|pipx|conda|mamba|poetry|uv|pdm|pipenv", "install|uninstall|add|remove|sync|lock|update|upgrade|create|pip|tool|venv", "", Reason::PackageInstall),
    CommandRule("gem|bundle|bundler|composer|brew|apt|apt-get|dnf|yum|pacman|apk|snap|port|choco|winget|scoop|nix|nix-env|cpan|luarocks|mise|asdf|rustup|nvm|flatpak|dpkg|rpm|zypper", "", "", Reason::PackageInstall),
    CommandRule("go", "get|install|mod|work", "", Reason::PackageInstall),
    CommandRule("dotnet", "add|restore|tool|remove", "", Reason::PackageInstall),
    // Builds and project scripts
    CommandRule("npm|pnpm|yarn|bun|deno", "run|start|build|exec|x|task|dev|serve|run-script|bench", "", Reason::Build),
    CommandRule("cargo", "build|run|b|r|bench|fix|xtask|clean|package", "", Reason::Build),
    CommandRule("go", "build|run|generate|clean|tool", "", Reason::Build),
    CommandRule("make|gmake|just|task|rake|ninja|cmake|meson|bazel|bazelisk|buck2|nx|turbo|mvn|mvnw|gradle|gradlew|ant|xcodebuild|swift|dotnet|zig|gcc|g++|cc|clang|clang++|rustc|javac|webpack|vite|rollup|esbuild|next|nuxt|astro|parcel|sbt|mix|stack|cabal|gulp|grunt|tox|nox", "", "", Reason::Build),
    CommandRule("pre-commit|husky|lefthook", "", "", Reason::RunsScript),
    // Databases
    CommandRule("prisma", "migrate deploy", "", Reason::ProductionFlagCandidate),
    CommandRule("prisma", "migrate|db", "", Reason::DatabaseMigration),
    CommandRule("prisma", "migrate reset", "", Reason::DestructiveSql),
    CommandRule("prisma", "db push", "--accept-data-loss --force-reset", Reason::DestructiveSql),
    CommandRule("alembic", "upgrade|downgrade|stamp|revision", "", Reason::DatabaseMigration),
    CommandRule("drizzle-kit", "push|migrate|drop|generate", "", Reason::DatabaseMigration),
    CommandRule("flyway|liquibase|goose|dbmate|atlas|golang-migrate|migrate|tern", "", "", Reason::DatabaseMigration),
    CommandRule("rails|rake", "db:*", "", Reason::DatabaseMigration),
    CommandRule("rails|rake", "db:drop*|db:reset*|db:purge*|db:truncate*", "", Reason::DestructiveSql),
    CommandRule("diesel", "migration|database|setup", "", Reason::DatabaseMigration),
    CommandRule("sqlx", "migrate|database|mig|db", "", Reason::DatabaseMigration),
    CommandRule("dropdb|dropuser|pg_restore", "", "", Reason::DestructiveSql),
    CommandRule("psql|mysql|mariadb|sqlite3|sqlite|mongo|mongosh|redis-cli|clickhouse-client|clickhouse|cqlsh|sqlcmd|duckdb|createdb|pg_dump|mysqldump|mongodump", "", "", Reason::DatabaseClient),
    // Containers
    CommandRule("docker|podman|nerdctl|buildah|skopeo", "push|login|manifest", "", Reason::RemoteChange),
    CommandRule("docker|podman|nerdctl", "run|create|exec", "--privileged --cap-add --pid=host --userns=host", Reason::PrivilegeEscalation),
    CommandRule("docker|podman|nerdctl", "system|volume|image|container|network|builder prune|rm|remove", "", Reason::DiscardChanges),
    CommandRule("docker|podman|nerdctl|docker-compose|podman-compose|colima|minikube|kind|vagrant|buildah|skopeo|lima|limactl", "", "", Reason::ContainerRun),
    CommandRule("docker", "compose down|rm", "-v --volumes", Reason::DiscardChanges),
    // The machine
    CommandRule("mkfs|mkfs.*|fdisk|sfdisk|gdisk|parted|wipefs|diskutil|mkswap|cryptsetup|lvremove|vgremove|pvremove|zpool|zfs|hdparm|blkdiscard", "", "", Reason::SystemDamage),
    CommandRule("shutdown|reboot|halt|poweroff|init|telinit", "", "", Reason::SystemDamage),
    CommandRule("shred|srm", "", "", Reason::RecursiveDelete),
    CommandRule("truncate", "", "", Reason::FileDelete),
    CommandRule("iptables|ip6tables|nft|ufw|firewall-cmd|pfctl|sysctl|modprobe|insmod|rmmod|setenforce|csrutil|spctl|nvram|mount|umount|swapoff|setcap", "", "", Reason::PrivilegeEscalation),
    CommandRule("useradd|usermod|userdel|groupadd|groupmod|groupdel|adduser|deluser|passwd|chpasswd|visudo|dscl|chsh|newgrp|sg|login", "", "", Reason::PrivilegeEscalation),
    CommandRule("chown|chgrp|setfacl|chattr|chflags", "", "", Reason::PermissionChange),
    CommandRule("chmod", "", "-R --recursive", Reason::PermissionChange),
    CommandRule("crontab|at|batch|systemctl|launchctl|service|loginctl|update-rc.d|chkconfig|schtasks|rc-service|rc-update", "", "", Reason::Persistence),
    CommandRule("defaults", "write|delete|import", "", Reason::Persistence),
    CommandRule("osascript|open|xdg-open|start|xdotool|ydotool", "", "", Reason::RunsScript),
    CommandRule("kill|pkill|killall|taskkill|skill|renice", "", "", Reason::ProcessControl),
    CommandRule("printenv", "", "", Reason::EnvironmentRead),
    // Network
    CommandRule("nc|ncat|netcat|socat|telnet|ngrok|cloudflared|chisel|mail|mailx|sendmail|mutt", "", "", Reason::NetworkWrite),
    CommandRule("ssh|mosh|rsh|sshpass|vagrant|autossh", "", "", Reason::RemoteExecution),
    CommandRule("ssh-keygen|ssh-add|ssh-copy-id|ssh-agent|gpg|gpg2|age|openssl|keytool", "", "", Reason::SecretFileAccess),
    CommandRule("sftp|ftp|lftp|tftp|rclone|s3cmd|gsutil|azcopy|croc|wormhole|magic-wormhole|transfer", "", "", Reason::FileUpload),
    CommandRule("curl|wget|http|https|xh|aria2c|axel|lynx|w3m|links|ping|dig|nslookup|host|traceroute|nmap|whois|yt-dlp", "", "", Reason::NetworkAccess),
    CommandRule("wget", "", "--post-data --post-file --method --body-data --body-file", Reason::NetworkWrite),
    CommandRule("wget", "", "--post-file --body-file", Reason::FileUpload),
    // Files
    CommandRule("rm|unlink|rmdir|trash", "", "", Reason::FileDelete),
    CommandRule("cp|mv|touch|mkdir|tee|install|ln|patch|apply_patch|dd|unzip|gunzip|bunzip2|unxz|gzip|bzip2|xz|zstd|zip|tar|7z|split|csplit|mktemp|chmod|rename|sponge|mkfifo|sed|ed|ex|dos2unix|setfattr|xattr", "", "", Reason::FileChange),
    CommandRule("vi|vim|nvim|nano|emacs|code|cursor|subl", "", "", Reason::FileChange),
    // Latch
    CommandRule("latch", "approve|deny|resolve|away|pair|devices|shim|hook|uninstall|config|policy|stop|shutdown|daemon|revoke|init|install|login|upgrade", "", Reason::LatchTampering),
    CommandRule("latchd", "", "", Reason::LatchTampering),
    CommandRule("systemctl|launchctl|service", "* *latch*", "", Reason::LatchTampering),
    CommandRule("brew", "services * *latch*", "", Reason::LatchTampering),
    CommandRule("brew|cargo|npm|pnpm|yarn|apt|apt-get|dnf|yum|pacman|snap", "uninstall|remove|rm|purge|un latch|latchd|latch-cli|latch-daemon", "", Reason::LatchTampering),
    // Starting an agent without its hooks or its questions
    CommandRule("claude", "", "--bare --settings --setting-sources --dangerously-skip-permissions", Reason::PolicyTampering),
    CommandRule("codex", "", "--yolo --dangerously-bypass-approvals-and-sandbox", Reason::PolicyTampering),
];

/// Commands that only read, or only change the shell that runs them. The third
/// field lists options that make them do more; with one of those, or with any
/// other finding, the command is not low risk.
pub(crate) const LOW_RISK: &[(&str, &str, &str)] = &[
    (
        "ls|cat|head|tail|wc|grep|egrep|fgrep|zgrep|nl|cut|tr|uniq|comm|diff|cmp|column|fold|fmt|paste|join|tac|rev\
         |basename|dirname|realpath|readlink|pwd|stat|file|du|df|which|whereis|type|whoami|id|groups|uname|arch\
         |hostname|uptime|nproc|free|ps|pgrep|lsof|sleep|true|false|:|test|[|seq|expr|bc|md5sum|sha1sum|sha256sum\
         |sha512sum|shasum|md5|cksum|b2sum|od|xxd|hexdump|strings|jq|base64|help|tty|clear|less|more|cal|numfmt|look\
         |locale|getconf|tokei|cloc|scc|exa|eza|sw_vers|tput|zcat|bzcat|xzcat|zless|nm|objdump|otool|ldd|dirs",
        "",
        "",
    ),
    ("echo|printf|cd|pushd|popd|exit|return|break|continue|shift|wait|read|unset|local|declare|typeset|readonly|getopts|jobs|fg|bg|disown|umask|let|history|export|hash|times|ulimit|set|shopt|mapfile|readarray", "", ""),
    ("sort", "", "-o --output --compress-program"),
    ("tree|yq|date|bat|ag|ack", "", "-o -i --in-place -s --set --pager --output"),
    ("rg", "", "--pre --hostname-bin"),
    ("sed|awk|gawk|mawk|nawk", "", "-i --in-place -f --file"),
    ("find", "", "-delete -exec* -ok* -fprint* -fls"),
    ("fd|fdfind", "", "-x -X --exec*"),
    (
        "git",
        "status|log|diff|show|blame|annotate|shortlog|describe|rev-parse|rev-list|ls-files|ls-tree|cat-file|grep\
         |merge-base|name-rev|diff-tree|diff-index|diff-files|for-each-ref|show-ref|count-objects|check-ignore\
         |check-attr|version|help|cherry|range-diff|whatchanged|var|fsck|show-branch",
        "--output --ext-diff --textconv -O --open-files-in-pager --upload-pack",
    ),
    ("git", "stash list|show", ""),
    ("git", "worktree|submodule|bisect list|status|log", ""),
    ("git", "remote show|get-url", ""),
    ("git", "config get|list", ""),
    ("cargo", "check|c|test|t|clippy|fmt|doc|tree|metadata|nextest|search|info|version|help|locate-project|deny|audit|outdated|machete", "--fix --config"),
    ("go|terraform|docker|kubectl|helm|deno", "version", ""),
    ("man", "", "-P --pager -H --html -C --config-file"),
    ("go", "test|vet|fmt|list|env|doc|version|help", "-exec -toolexec -vettool"),
    ("npm|pnpm|yarn|bun", "test|t|tst|test:*|lint|lint:*|typecheck|type-check|check|format|ls|list|ll|why|view|info|outdated|explain|root|bin|pkg|help", ""),
    ("npm|pnpm|yarn|bun", "run|run-script test|test:*|lint|lint:*|typecheck|type-check|check|format|format:check", ""),
    ("pytest|py.test|jest|vitest|unittest|mocha|ava|rspec|phpunit|ctest|eslint|prettier|tsc|biome|oxlint|stylelint|ruff|black|isort|flake8|pylint|mypy|pyright|rubocop|golangci-lint|staticcheck|gofmt|goimports|rustfmt|shellcheck|shfmt|hadolint|actionlint|markdownlint|yamllint|clang-format|clang-tidy|ktlint|swiftlint|swiftformat|codespell|typos|taplo", "", "-c --config --rcfile --fix --write -w -i --in-place"),
    ("terraform|tofu|terragrunt", "validate|fmt|show|output|version|graph|providers", ""),
    ("kubectl|oc|k", "get|describe|logs|top|explain|version|api-resources|api-versions|cluster-info|diff|events", ""),
    ("helm", "list|ls|status|get|history|show|template|lint|search|version|repo", ""),
    ("docker|podman|nerdctl", "ps|images|logs|inspect|version|info|stats|top|port|diff|history|search", ""),
    ("docker|podman", "compose|container|image|volume|network ps|ls|logs|config|inspect|list", ""),
    ("gh|glab", "pr|mr|issue|release|repo|workflow|run|label|project|gist|cache|variable|ci view|list|diff|status|checks|watch", ""),
    ("gh|glab", "search|status|version|browse", ""),
    ("pip|pip3|poetry|uv|conda|gem|brew|bundle", "list|show|freeze|check|info|search|outdated|config|tree", ""),
    ("systemctl|service", "status|is-active|is-enabled|list-units|show", ""),
    ("launchctl", "list|print", ""),
    ("defaults", "read|domains|find", ""),
    ("make|just", "help", ""),
    ("latch", "status|doctor|version|help", ""),
    ("latch", "devices list", ""),
];

/// Options that take a value in the next word and come before the subcommand.
pub(crate) const GLOBAL_VALUE_OPTIONS: &[(&str, &str)] = &[
    ("git", "-C -c --git-dir --work-tree --namespace --exec-path --config-env --attr-source"),
    (
        "kubectl|oc|k|helm",
        "-n --namespace --context --cluster --kubeconfig --user -s --server --token --as --kube-context",
    ),
    ("docker|podman|nerdctl", "-H --host -c --context --config -l --log-level"),
    ("npm|pnpm|yarn|bun", "--prefix -C --dir --cwd --filter -F -w --workspace"),
    ("aws", "--profile --region --output --endpoint-url --query --color --ca-bundle"),
    ("gcloud", "--project --account --configuration --format --region --zone"),
    ("cargo", "--config -C --color -Z"),
    ("gh|glab", "-R --repo --hostname"),
    ("make|gmake|just", "-C -f -j -o -W --directory --file --justfile"),
    ("systemctl", "-H --host -M --machine"),
    ("poetry|uv|pdm", "-C --directory --project -P"),
];

/// Commands whose operands are text, not paths.
pub(crate) const TEXT_COMMANDS: &str = "echo|printf|expr|seq|sleep|exit|return|let|export|local|declare|typeset|readonly|unset|read|which|type|man|help|kill|pkill|killall|pgrep|uname|test:|trap|basename|dirname|tput|set|shopt|date|:";

/// Commands that show or test the names of files, not their content.
pub(crate) const NAME_COMMANDS: &str = "ls|test|[|stat|realpath|readlink";

/// Commands whose first operand is a pattern or a program.
pub(crate) const PATTERN_FIRST: &str = "grep|egrep|fgrep|zgrep|rg|ag|ack|sed|awk|gawk|mawk|nawk|jq|yq|fd|fdfind|tr";

/// Commands that change every path they are given. `cp` is handled apart.
pub(crate) const WRITE_COMMANDS: &str = "touch|mkdir|tee|install|ln|truncate|chmod|chown|chgrp|shred|srm|patch|unzip|gunzip|gzip|bzip2|xz|zip|tar|mktemp|rsync|sponge|mkfifo|sed|rename|setfacl|chattr|chflags|split|csplit|ed|ex|vi|vim|nvim|nano|emacs|dos2unix|xattr|setfattr|zstd|7z";

/// Commands that remove or move every path they are given.
pub(crate) const REMOVE_COMMANDS: &str = "rm|rmdir|unlink|mv|trash|shred|srm";

/// Programs that run other code when these variables are set.
pub(crate) const DANGEROUS_VARIABLES: &str = "PATH|CDPATH|LD_*|DYLD_*|BASH_ENV|ENV|IFS|PS4|SHELLOPTS|BASHOPTS|PROMPT_COMMAND|ZDOTDIR|SHELL|HOME|NODE_OPTIONS|NODE_PATH|PYTHONSTARTUP|PYTHONPATH|PYTHONHOME|PYTHONINSPECT|PERL5OPT|PERL5LIB|PERL5DB|RUBYOPT|RUBYLIB|JAVA_TOOL_OPTIONS|_JAVA_OPTIONS|JDK_JAVA_OPTIONS|GIT_*|EDITOR|VISUAL|PAGER|MANPAGER|LESSOPEN|LESSCLOSE|BROWSER|RUSTC|RUSTC_WRAPPER|RUSTC_WORKSPACE_WRAPPER|RUSTFLAGS|RUSTDOC|CARGO|CARGO_HOME|CARGO_ALIAS_*|CARGO_BUILD_RUST*|CARGO_TARGET_*_RUNNER|CARGO_TARGET_*_LINKER|CC|CXX|LD|AR|MAKEFLAGS|GOFLAGS|npm_config_*|NPM_CONFIG_*|PIP_*|KUBECONFIG|LATCH_*|AWS_ENDPOINT_URL*|*_PROXY|*_proxy|SSL_CERT_*|REQUESTS_CA_BUNDLE|NODE_EXTRA_CA_CERTS|NODE_TLS_REJECT_UNAUTHORIZED";

/// Variables that do not stop an allow rule from matching.
pub(crate) const HARMLESS_VARIABLES: &str = "CI|NODE_ENV|RUST_LOG|RUST_BACKTRACE|FORCE_COLOR|NO_COLOR|CLICOLOR|CLICOLOR_FORCE|TERM|LANG|LC_*|TZ|DEBUG|LOG_LEVEL|VERBOSE|COLUMNS|LINES|CARGO_TERM_COLOR|GIT_TERMINAL_PROMPT|GIT_AUTHOR_*|GIT_COMMITTER_*|PYTHONUNBUFFERED|PYTHONDONTWRITEBYTECODE";

/// Git settings that make Git run another program.
pub(crate) const GIT_PROGRAM_SETTINGS: &str = "alias.*|core.pager|core.sshcommand|core.editor|core.hookspath|core.fsmonitor|core.askpass|core.gitproxy|core.worktree|diff.external|diff.*.command|diff.*.textconv|difftool.*|mergetool.*|merge.*.driver|credential.*|filter.*|pager.*|sequence.editor|gpg.*|protocol.*|include.path|includeif.*|init.templatedir|uploadpack.*|remote.*.uploadpack|remote.*.receivepack|remote.*.url|url.*|http.proxy|http.sslverify|interactive.difffilter|submodule.*.update|trailer.*|web.browser|browser.*|man.*";

/// Shells: they run their script argument, or standard input.
pub(crate) const SHELLS: &str =
    "sh|bash|zsh|dash|ksh|ash|mksh|rbash|busybox-sh|fish|csh|tcsh|yash|pwsh|powershell|cmd|elvish|nu|xonsh";

/// Language interpreters, with the options that take code.
pub(crate) const INTERPRETERS: &[(&str, &str)] = &[
    ("python|python2|python3|python3.*|pypy|pypy3|ipython", "-c"),
    ("node|nodejs", "-e -p --eval --print -r --require --import"),
    ("deno", "eval"),
    ("bun", "-e --eval -p --print"),
    ("ruby|irb", "-e -r"),
    ("perl", "-e -E -M"),
    ("php", "-r -B -R"),
    ("lua|luajit", "-e -l"),
    ("osascript", "-e -l"),
    ("rscript|r", "-e"),
    ("tclsh|wish|expect|groovy|scala|jshell|ghci|gdb|lldb", "-e -c -ex --eval -o"),
];

/// How to find the command that a wrapper runs.
pub(crate) struct Wrapper {
    /// `name`, or `name subcommand` with alternatives.
    pub command: &'static str,
    /// Options that take a value in the next word.
    pub value_options: &'static str,
    /// Options without a value.
    pub flags: &'static str,
    /// Operands before the command.
    pub skip: usize,
    /// An allow rule for the inner command also covers the wrapped one.
    pub transparent: bool,
    pub reason: Option<Reason>,
}

const fn wrapper(command: &'static str, value_options: &'static str, flags: &'static str) -> Wrapper {
    Wrapper { command, value_options, flags, skip: 0, transparent: false, reason: None }
}

/// Commands that run the command in their arguments. `xargs`, `find -exec`,
/// `eval`, `ssh` and shells have their own code in `analysis.rs`. When an
/// option is not listed here, every argument is tried as the inner command.
pub(crate) const WRAPPERS: &[Wrapper] = &[
    Wrapper {
        reason: Some(Reason::PrivilegeEscalation),
        ..wrapper(
            "sudo|sudoedit",
            "-u -g -h -p -C -D -R -T -r -t -U --user --group --host --prompt --chdir --chroot --role --type --close-from --command-timeout --other-user",
            "-A -b -E -e -H -i -K -k -l -n -P -S -s -V -v --login --shell --non-interactive --preserve-env --stdin --background --set-home --edit --list --validate --reset-timestamp --remove-timestamp",
        )
    },
    Wrapper { reason: Some(Reason::PrivilegeEscalation), ..wrapper("doas", "-u -C -a", "-n -s -L") },
    Wrapper { reason: Some(Reason::PrivilegeEscalation), ..wrapper("pkexec", "--user", "--disable-internal-agent --keep-cwd") },
    Wrapper { reason: Some(Reason::PrivilegeEscalation), skip: 1, ..wrapper("chroot|gosu|su-exec", "--userspec --groups", "--skip-chdir") },
    Wrapper { reason: Some(Reason::PrivilegeEscalation), ..wrapper("runuser|setpriv|nsenter|unshare|systemd-run", "-u -g -G -t --user --target", "-m -i -n -p -r --mount --fork -f --scope --user") },
    Wrapper { transparent: true, ..wrapper("env", "-u -C --unset --chdir -a --argv0", "-i -0 -v - --ignore-environment --null --debug") },
    Wrapper { transparent: true, ..wrapper("time|gtime", "-f -o --format --output", "-p -v -l -a -h --verbose --append --portability") },
    Wrapper { transparent: true, ..wrapper("nohup|setsid|noglob|nocorrect|builtin|-", "", "-c -f -w --ctty --fork --wait") },
    Wrapper { transparent: true, ..wrapper("command", "", "-p") },
    Wrapper { transparent: true, ..wrapper("exec", "-a", "-c -l") },
    Wrapper { transparent: true, ..wrapper("nice", "-n --adjustment", "") },
    Wrapper { transparent: true, ..wrapper("ionice", "-c -n -p --class --classdata", "-t --ignore") },
    Wrapper { transparent: true, ..wrapper("stdbuf", "-i -o -e --input --output --error", "") },
    Wrapper { transparent: true, skip: 1, ..wrapper("timeout|gtimeout", "-k -s --kill-after --signal", "-v -f -p --foreground --preserve-status --verbose") },
    Wrapper { skip: 1, ..wrapper("taskset|chrt", "", "-a -b -c -f -i -m -o -p -r") },
    Wrapper { skip: 1, ..wrapper("flock", "-w -E --timeout --conflict-exit-code", "-e -s -x -u -n -o -F -v --exclusive --shared --nonblock --close --no-fork") },
    wrapper("caffeinate", "-t -w", "-d -i -m -s -u"),
    wrapper("strace|ltrace|dtruss", "-e -o -p -s -a -u -E -P -I -O -S", "-f -ff -c -C -d -i -k -q -r -t -tt -T -v -x -y -yy"),
    wrapper("busybox|toybox", "", ""),
    wrapper("xvfb-run|dbus-run-session|catchsegv|faketime|firejail|proot|fakeroot|unbuffer|rlwrap|entr|hyperfine|cross-env|dotenv|direnv|with-env|chronic|ts|retry|gtime|valgrind|perf|heaptrack|cpulimit|torsocks|proxychains|proxychains4", "-e -f -n -c -s", "-a -r -p -d"),
    Wrapper { reason: Some(Reason::PackageRunner), ..wrapper("npx|bunx|pnpx|uvx", "-p --package -c --call -w --workspace --from --with --python", "-y --yes -n --no --no-install -q --quiet --bun") },
    Wrapper { reason: Some(Reason::PackageRunner), ..wrapper("npm|pnpm|yarn|bun|pipx exec|x|dlx|run-cmd", "-p --package -c --call -w --workspace --filter -F -C", "-y --yes -r --recursive --silent -q --quiet") },
    wrapper("poetry|pipenv|pdm|hatch|uv|rye run", "--with --extra --group --python -p --package --env-file", "--no-sync --frozen --locked --isolated"),
    wrapper("bundle|bundler exec", "", "--keep-file-descriptors"),
    wrapper("mise|asdf exec", "", ""),
    Wrapper { skip: 1, ..wrapper("rustup run", "", "--install") },
];

/// Commands that hand their arguments to something this crate does not model.
/// Every argument is tried as a command, and only high findings are kept.
pub(crate) const RUNNERS: &str = "docker|podman|nerdctl|docker-compose|podman-compose|kubectl|oc|k|vagrant|tmux|screen|concurrently|nix|nix-shell|gdb|lldb|dtach|abduco|zellij|expect|script|minikube|colima|limactl|wsl|nodemon|watchexec|pm2|supervisorctl|foreman|overmind";

/// Path rules. The syntax is that of path rules in the configuration.
pub(crate) const SECRET_PATHS: &[&str] = &[
    ".env*",
    "*.env",
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".azure",
    ".gcloud",
    ".password-store",
    "id_rsa*",
    "id_dsa*",
    "id_ecdsa*",
    "id_ed25519*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "*.kdbx",
    "*.tfvars",
    "*.tfstate",
    ".netrc",
    "_netrc",
    ".npmrc",
    ".pypirc",
    ".pgpass",
    ".my.cnf",
    ".git-credentials",
    ".vault-token",
    ".htpasswd",
    "credentials.json",
    "service-account*.json",
    "secrets.y*ml",
    "secrets.json",
    "**/.docker/config.json",
    "**/.config/gcloud/**",
    "**/.config/gh/**",
    "**/.cargo/credentials*",
    "**/library/keychains/**",
    "/etc/shadow*",
    "/etc/gshadow*",
    "/etc/sudoers*",
    "/etc/sudoers.d/**",
    "/proc/*/environ",
    "/proc/*/mem",
];

/// Paths that are sensitive when an action changes them.
pub(crate) const SENSITIVE_WRITES: &[(&str, Reason)] = &[
    (".latch.toml", Reason::PolicyTampering),
    ("**/.claude/hooks/**", Reason::PolicyTampering),
    ("**/.claude/plugins/**", Reason::PolicyTampering),
    ("**/.codex/**", Reason::PolicyTampering),
    ("**/.cursor/hooks*/**", Reason::PolicyTampering),
    ("**/.opencode/plugin*/**", Reason::PolicyTampering),
    ("**/.config/opencode/**", Reason::PolicyTampering),
    ("**/.github/workflows/**", Reason::CiWorkflow),
    ("**/.github/actions/**", Reason::CiWorkflow),
    (".gitlab-ci*.yml", Reason::CiWorkflow),
    (".circleci", Reason::CiWorkflow),
    (".buildkite", Reason::CiWorkflow),
    (".travis.yml", Reason::CiWorkflow),
    (".drone.yml", Reason::CiWorkflow),
    ("jenkinsfile*", Reason::CiWorkflow),
    ("azure-pipelines*.yml", Reason::CiWorkflow),
    ("bitbucket-pipelines.yml", Reason::CiWorkflow),
    ("dockerfile*", Reason::ContainerConfig),
    ("*.dockerfile", Reason::ContainerConfig),
    ("containerfile*", Reason::ContainerConfig),
    ("docker-compose*", Reason::ContainerConfig),
    ("compose*.y*ml", Reason::ContainerConfig),
    ("auth", Reason::AuthCode),
    ("authentication", Reason::AuthCode),
    ("authorization", Reason::AuthCode),
    ("oauth*", Reason::AuthCode),
    ("auth.*", Reason::AuthCode),
    ("iam", Reason::AuthCode),
    ("security", Reason::AuthCode),
    ("migrations", Reason::DatabaseMigration),
    ("migrate", Reason::DatabaseMigration),
    (".git", Reason::GitInternals),
    (".gitconfig", Reason::GitInternals),
    (".husky", Reason::GitInternals),
    (".bashrc", Reason::Persistence),
    (".bash_profile", Reason::Persistence),
    (".bash_aliases", Reason::Persistence),
    (".profile", Reason::Persistence),
    (".zshrc", Reason::Persistence),
    (".zshenv", Reason::Persistence),
    (".zprofile", Reason::Persistence),
    ("**/.config/fish/**", Reason::Persistence),
    ("**/library/launchagents/**", Reason::Persistence),
    ("**/library/launchdaemons/**", Reason::Persistence),
    ("**/.config/systemd/**", Reason::Persistence),
    ("**/.config/autostart/**", Reason::Persistence),
    ("/etc/cron*/**", Reason::Persistence),
    ("/etc/crontab", Reason::Persistence),
    ("/etc/systemd/**", Reason::Persistence),
    ("/etc/profile*/**", Reason::Persistence),
    ("cargo.lock", Reason::LockfileChange),
    ("package-lock.json", Reason::LockfileChange),
    ("npm-shrinkwrap.json", Reason::LockfileChange),
    ("pnpm-lock.yaml", Reason::LockfileChange),
    ("yarn.lock", Reason::LockfileChange),
    ("bun.lock*", Reason::LockfileChange),
    ("deno.lock", Reason::LockfileChange),
    ("poetry.lock", Reason::LockfileChange),
    ("pdm.lock", Reason::LockfileChange),
    ("uv.lock", Reason::LockfileChange),
    ("pipfile.lock", Reason::LockfileChange),
    ("gemfile.lock", Reason::LockfileChange),
    ("composer.lock", Reason::LockfileChange),
    ("go.sum", Reason::LockfileChange),
    ("flake.lock", Reason::LockfileChange),
];

/// Endings of files that show how a `.env` file looks, without the values.
pub(crate) const ENV_TEMPLATES: &[&str] = &[".example", ".sample", ".template", ".tmpl", ".dist"];

/// Files that say which hooks a harness runs. Changing one can cut Latch out,
/// so it is denied. Other files in these directories only ask.
pub(crate) const HOOK_FILES: &[&str] = &[
    "**/.claude/settings*.json",
    "**/.codex/hooks.json",
    "**/.codex/config.toml",
    "**/.gemini/settings.json",
    "**/.cursor/hooks.json",
];

/// Directories that hold those files. Removing one removes the hooks.
pub(crate) const HOOK_DIRECTORIES: &[&str] = &[".claude", ".codex", ".gemini", ".cursor"];

/// What a harness tool does, by its name in lower case without punctuation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ToolKind {
    Shell,
    Read,
    Edit,
    Network,
    /// Only changes the agent's own state, such as its task list, or starts
    /// a sub-agent, whose own calls are judged one by one.
    Internal,
    /// Puts a question to the user. An allow would answer it for them.
    Question,
    Unknown,
}

const TOOLS: &[(&str, ToolKind)] = &[
    ("bash|shell|sh|zsh|exec|execcommand|runcommand|runshellcommand|runterminalcmd|runterminalcommand|runinterminal|terminal|localshell|shellcommand|command|executecommand|powershell|pwsh|cmd|unifiedexec", ToolKind::Shell),
    ("read|readfile|readfiles|readmanyfiles|view|viewfile|viewimage|open|cat|grep|grepsearch|search|searchfiles|searchfilecontent|codebasesearch|filesearch|glob|find|findfiles|ls|list|listdir|listdirectory|listfiles|notebookread|lsp*|diagnostics|bashoutput", ToolKind::Read),
    ("edit|editfile|write|writefile|writetofile|createfile|create|multiedit|multiedits|notebookedit|applypatch|applydiff|patch|strreplace|strreplaceeditor|strreplacebasededittool|replace|replaceinfile|insert|insertedit|deletefile|delete|deletefiles|movefile|rename|renamefile|searchreplace", ToolKind::Edit),
    ("webfetch|fetch|fetchurl|websearch|googlewebsearch|browser|browseraction|urlfetch", ToolKind::Network),
    // `ExitPlanMode` and `AskUserQuestion` are in Claude Code's documentation,
    // `request_permissions` in Codex's source. To verify: the other names, which
    // stand for the same tools in other harnesses.
    ("exitplanmode|exitplan|planexit|submitplan|presentplan|createplan|planmoderespond|askuserquestion|askuser|askquestion|askfollowupquestion|question|requestuserinput|switchmode|setmode|changemode|switchagent|setpermissionmode|requestpermissions|requestpermission", ToolKind::Question),
    // `EnterPlanMode` only takes rights away.
    ("todowrite|todoread|updateplan|enterplanmode|think|task|agent|taskcreate|taskupdate|taskget|tasklist|taskoutput|toolsearch", ToolKind::Internal),
];

pub(crate) fn tool_kind(name: &str) -> ToolKind {
    // An MCP tool can have any name, so its name says nothing about it.
    if name.starts_with("mcp__") || name.contains(['/', ':', '.']) {
        return ToolKind::Unknown;
    }
    let name: String = name.chars().filter(char::is_ascii_alphanumeric).collect::<String>().to_lowercase();
    TOOLS.iter().find(|(names, _)| one_of(names, &name)).map_or(ToolKind::Unknown, |(_, kind)| *kind)
}

/// Command names from a table, for finding the entries of one command fast.
struct NameIndex {
    exact: HashMap<&'static str, Vec<usize>>,
    patterns: Vec<(&'static str, usize)>,
}

impl NameIndex {
    fn new(lists: impl Iterator<Item = &'static str>) -> Self {
        let mut index = NameIndex { exact: HashMap::new(), patterns: Vec::new() };
        for (at, list) in lists.enumerate() {
            for name in list.split('|') {
                if name.contains('*') {
                    index.patterns.push((name, at));
                } else {
                    index.exact.entry(name).or_default().push(at);
                }
            }
        }
        index
    }

    /// Positions in the table, in order.
    fn find(&self, name: &str) -> Vec<usize> {
        let mut found = self.exact.get(name).cloned().unwrap_or_default();
        found.extend(self.patterns.iter().filter(|(p, _)| glob_match(p, name)).map(|(_, at)| *at));
        found.sort_unstable();
        found.dedup();
        found
    }
}

/// The entries of [`COMMAND_RULES`] for a command.
pub(crate) fn rules_for(name: &str) -> impl Iterator<Item = &'static CommandRule> {
    static INDEX: LazyLock<NameIndex> = LazyLock::new(|| NameIndex::new(COMMAND_RULES.iter().map(|rule| rule.0)));
    INDEX.find(name).into_iter().map(|at| &COMMAND_RULES[at])
}

/// The operands and forbidden options in [`LOW_RISK`] for a command.
pub(crate) fn low_risk_for(name: &str) -> impl Iterator<Item = (&'static str, &'static str)> {
    static INDEX: LazyLock<NameIndex> = LazyLock::new(|| NameIndex::new(LOW_RISK.iter().map(|entry| entry.0)));
    INDEX.find(name).into_iter().map(|at| (LOW_RISK[at].1, LOW_RISK[at].2))
}

/// Whether `name` matches one entry of a `|` list.
pub(crate) fn one_of(list: &str, name: &str) -> bool {
    list.split('|').any(|entry| glob_match(entry, name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reason_names_are_unique_and_found_again() {
        for reason in Reason::ALL {
            assert_eq!(Reason::from_name(reason.as_str()), Some(*reason));
            assert!(reason.as_str().chars().all(|c| c.is_ascii_lowercase() || c == '_'));
        }
        assert_eq!(Reason::from_name("nope"), None);
    }

    #[test]
    fn tables_have_no_stray_spaces() {
        for CommandRule(commands, _, _, _) in COMMAND_RULES {
            assert!(!commands.contains(' '), "{commands}");
        }
        for (commands, _, _) in LOW_RISK {
            assert!(!commands.contains(' '), "{commands}");
        }
        for list in [TEXT_COMMANDS, PATTERN_FIRST, WRITE_COMMANDS, REMOVE_COMMANDS, SHELLS, RUNNERS] {
            assert!(!list.contains(' ') && !list.contains("||"), "{list}");
        }
        for pattern in HOOK_FILES {
            assert!(crate::pattern::PathPattern::parse(pattern).is_ok());
        }
        for (pattern, _) in SENSITIVE_WRITES {
            assert!(crate::pattern::PathPattern::parse(pattern).is_ok());
        }
        for pattern in SECRET_PATHS {
            assert!(crate::pattern::PathPattern::parse(pattern).is_ok());
        }
    }

    #[test]
    fn tool_names_are_recognised_in_any_style() {
        assert_eq!(tool_kind("Bash"), ToolKind::Shell);
        assert_eq!(tool_kind("run_terminal_cmd"), ToolKind::Shell);
        assert_eq!(tool_kind("apply_patch"), ToolKind::Edit);
        assert_eq!(tool_kind("lsp_definition"), ToolKind::Read);
        assert_eq!(tool_kind("mcp__files__read"), ToolKind::Unknown);
        assert_eq!(tool_kind("exit_plan_mode"), ToolKind::Question);
    }
}
