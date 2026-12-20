#!/usr/bin/env node
const { program } = require("commander");
const { runImport } = require("../src/jobs");

program
  .command("import <file>")
  .action((file) => runImport(file));

program.parse();
