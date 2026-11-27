'use strict';
module.exports = {
  prefix: 'zovoSwiftview',
  triesKey: 'zovoSwiftview.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditSwiftConfig', title: 'Audit Swift SPM & CocoaPods', command: 'zovoSwiftview.auditSwiftConfig' },
    { id: 'diffSwiftConfigs', title: 'Compare two Swift manifests', command: 'zovoSwiftview.diffSwiftConfigs' },
    { id: 'exportSwiftInventory', title: 'Export Swift dependency inventory', command: 'zovoSwiftview.exportSwiftInventory' },
  ],
};
