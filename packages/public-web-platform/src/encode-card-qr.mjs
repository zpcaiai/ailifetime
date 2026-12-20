import { readFileSync } from "node:fs";
import QRCode from "qrcode";

const { url, version } = JSON.parse(readFileSync(0, "utf8"));
try {
  const options = { errorCorrectionLevel: "M" };
  if (version !== null) options.version = version;
  const { size, data } = QRCode.create(url, options).modules;
  process.stdout.write(JSON.stringify({ size, data: [...data] }));
} catch {
  process.exitCode = 2;
}
