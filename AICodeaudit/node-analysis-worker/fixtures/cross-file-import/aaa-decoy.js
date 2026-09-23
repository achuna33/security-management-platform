'use strict';

const { exec } = require('child_process');

export function runCmd(cmd) {
  exec('echo decoy ' + cmd);
}
