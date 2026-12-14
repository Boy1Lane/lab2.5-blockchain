import { execSync } from "node:child_process";

function run(cmd) {
  return execSync(cmd, { encoding: "utf8" }).trim();
}

try {
  const branch = run("git rev-parse --abbrev-ref HEAD");
  if (branch === "main") {
    console.warn(
      "\x1b[33m[warning]\x1b[0m Ban dang commit truc tiep tren nhanh 'main'. " +
        "Khuyen nghi chuyen sang nhanh rieng (feat/*) va tao Pull Request."
    );
  }

  const stagedOutput = run("git diff --cached --name-only");
  if (stagedOutput) {
    const stagedFiles = stagedOutput.split(/\r?\n/).filter(Boolean);

    const envLeaks = stagedFiles.filter((file) => {
      const base = file.split("/").pop() ?? "";
      return (
        base === ".env" || (base.startsWith(".env.") && base !== ".env.example")
      );
    });
    if (envLeaks.length > 0) {
      console.error(
        "\x1b[31m[error]\x1b[0m Phat hien file env nhay cam trong staging: " +
          envLeaks.join(", ")
      );
      console.error("Hay bo khoi staging bang: git reset HEAD <file>");
      process.exit(1);
    }

    const sharedTouches = stagedFiles.filter((file) =>
      file.startsWith("packages/shared/")
    );
    if (sharedTouches.length > 0 && branch !== "main") {
      console.warn(
        "\x1b[33m[warning]\x1b[0m Commit co sua file trong packages/shared/ (da dong bang): " +
          sharedTouches.join(", ")
      );
    }
  }
} catch {
  // Khong chan commit neu moi truong git chua khoi tao day du
}
