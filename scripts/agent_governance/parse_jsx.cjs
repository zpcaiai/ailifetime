const fs = require('node:fs');
const parser = require('./vendor/babel-parser.cjs');

const suffix = process.argv[2];
const plugins = [];
if (suffix === '.ts' || suffix === '.tsx') plugins.push('typescript');
if (suffix === '.js' || suffix === '.jsx' || suffix === '.tsx') plugins.push('jsx');

try {
  parser.parse(fs.readFileSync(0, 'utf8'), { sourceType: 'unambiguous', plugins });
} catch (error) {
  const line = Number.isInteger(error.loc?.line) ? error.loc.line : 0;
  process.stderr.write(`Babel rejected source at line ${line}\n`);
  process.exitCode = 1;
}
