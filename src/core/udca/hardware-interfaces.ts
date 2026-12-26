/**
 * Shared leaf definition of UDCA/SDIM hardware interface classes.
 * Extracted to eliminate circular type imports between udca/types and sdim/types.
 */
export type HardwareInterfaceClass =
  | 'usb_host'
  | 'bluetooth_le'
  | 'wifi'
  | 'ethernet'
  | 'cellular'
  | 'satellite'
  | 'mesh_radio'
  | 'gpu_compute'
  | 'npu_accelerator'
  | 'local_cpu'
  | 'filesystem_storage'
  | 'sensor_bus'
  | 'industrial_controller';
