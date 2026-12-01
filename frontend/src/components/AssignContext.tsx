import { createContext, useContext } from 'react';
import type { Assigner } from '../lib/assign';

/** Present only for platform admins: lets machine dialogs give passwords to platform users. */
export const AssignContext = createContext<Assigner | null>(null);

export const useAssigner = () => useContext(AssignContext);
