'use strict';
module.exports = {
  prefix: 'zovoGha',
  triesKey: 'zovoGha.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditSecurity', title: 'Audit GitHub Actions security and SHA pinning', command: 'zovoGha.auditSecurity' },
    { id: 'diffWorkflows', title: 'Compare two GitHub Actions workflows', command: 'zovoGha.diffWorkflows' },
    { id: 'exportPipelineDoc', title: 'Export workflow DAG and action inventory', command: 'zovoGha.exportPipelineDoc' },
  ],
};
