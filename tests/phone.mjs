// Opens the one-time page as a phone would, with its own script, and sends
// a token: node phone.mjs URL TOKEN
const [url, token] = process.argv.slice(2);
const { origin, pathname, hash } = new URL(url);
const page = await fetch(origin + pathname);
const html = await page.text();
const element = { textContent: '', value: '', remove() {} };
const document = { getElementById: () => element };
element.value = `Use this token:\n${token}\nKeep it safe`;
const here = (path, options) => fetch(origin + path, options);
const script = html.match(/<script>([\s\S]*)<\/script>/)[1];
new Function('document', 'location', 'fetch', script)(document, { pathname, hash }, here);
await element.onsubmit({ preventDefault() {} });
console.log(page.status, element.textContent);
