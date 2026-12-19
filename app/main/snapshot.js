// Developer aid: with THREATIFY_UI_SNAPSHOT=<folder>, the app opens each
// screen, saves a PNG of it and quits. Not used in normal runs.
const fs = require("fs");
const path = require("path");

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function run(win, folder, app) {
  fs.mkdirSync(folder, { recursive: true });
  const js = (code) => win.webContents.executeJavaScript(code, true);
  const shot = async (name) => {
    await wait(700);
    const image = await win.webContents.capturePage();
    fs.writeFileSync(path.join(folder, `${name}.png`), image.toPNG());
  };
  win.setSize(1280, 860);
  await wait(1500);
  const steps = [
    ["url", `document.querySelector('#urlInput').value='http://paypa1.com/login'; document.querySelector('#urlForm').requestSubmit();`],
    ["message", `document.querySelector('[data-view=message].nav-item').click(); document.querySelector('#messageInput').value='Aap ka JazzCash account band ho jayega. Abhi verify your account: http://jazzcash-rewards.com/claim'; document.querySelector('#messageForm').requestSubmit();`],
    ["email", `document.querySelector('[data-view=email].nav-item').click();`],
    ["image", `document.querySelector('[data-view=image].nav-item').click();`],
    ["login", `document.querySelector('[data-view=login].nav-item').click();`],
    ["history", `document.querySelector('[data-view=history].nav-item').click();`],
    ["settings", `document.querySelector('[data-view=settings].nav-item').click();`],
  ];
  for (const [name, code] of steps) {
    await js(code);
    await wait(name === "url" || name === "message" ? 6000 : 800);
    await shot(name);
  }
  app.exit(0);
}

module.exports = { run };
