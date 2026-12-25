import { useSyncExternalStore } from "react";

const never = () => () => {};

/** False until the page can react. The server sends the buttons before the code behind them is there, and a tap in between would be lost. */
export const useReady = (): boolean => useSyncExternalStore(never, () => true, () => false);
