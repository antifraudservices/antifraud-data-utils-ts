/** Shared dataset purpose codes for import requests and catalogue metadata. */
export const DatasetPurposes = Object.freeze({
  Report: 'report',
  Twin: 'twin',
} as const)

export type DatasetPurpose = typeof DatasetPurposes[keyof typeof DatasetPurposes]
