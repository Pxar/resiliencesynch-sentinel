/**
 * Wired Routes aggregator — mounts real routes under /api/v1/tenants/:tenantId/
 * Mount this BEFORE legacy routes so wired routes take precedence.
 *
 *   app.use('/api/v1/tenants/:tenantId', wiredRoutes);
 */

import express from 'express';
import plans from '../routes/plans.wired.js';
import crisis from '../routes/crisisRoom.wired.js';
import evidence from '../routes/evidence.wired.js';

const router = express.Router({ mergeParams: true });
router.use(plans);
router.use(crisis);
router.use(evidence);

export const wiredRoutes = router;
export default router;
