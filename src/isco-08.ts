/** WHO SMART Base's ISCO-08 system URI; this is not a universal ILO-assigned identifier.
 * https://smart.who.int/base/1.0.0/CodeSystem-ISCO08.html
 */
export const Isco08CodingSystem = 'http://www.ilo.org/public/english/bureau/stat/isco/isco08/' as const
/** HL7 Terminology's endorsed ISCO-08 identifier, distinct from the WHO profile URI.
 * https://terminology.hl7.org/en/NamingSystem-ISCO08.xml.html
 */
export const Isco08Hl7CodingSystem = 'urn:oid:2.16.840.1.113883.2.9.6.2.7' as const

/** Identifier equivalence only; this checks neither occupation membership nor authority. */
export function isIsco08CodingSystem(input: unknown): boolean {
  if (typeof input !== 'string') return false
  const value = input.trim()
  return value === Isco08CodingSystem || value === Isco08Hl7CodingSystem
    || ['isco-08', 'org.ilo.isco', 'org.ilo.isco-08'].includes(value.toLowerCase())
}

/** Reads a classification token or native Coding-shaped value; membership and permissions remain separate checks. */
export function readIsco08Code(input: unknown): string | undefined {
  let system: unknown, code: unknown
  if (typeof input === 'string') {
    const parts = input.trim().split('|')
    if (parts.length !== 2) return undefined
    ;[system, code] = parts
  } else if (input && typeof input === 'object' && !Array.isArray(input)
    && Object.hasOwn(input, 'system') && Object.hasOwn(input, 'code')) {
    ;({ system, code } = input as { system: unknown; code: unknown })
  } else return undefined
  return isIsco08CodingSystem(system) && typeof code === 'string' && /^[0-9]{1,4}$/u.test(code) ? code : undefined
}

/** ISCO-08 codings; ILO classification: https://isco.ilo.org/ */
function occupation<const Code extends string>(code:Code,display:string){
  return Object.freeze({system:Isco08CodingSystem,code,display})
}

/** Curated standard occupations, not the full classification; eligibility and access belong to consumers. */
export const Isco08Occupations=Object.freeze({
  SecondaryEducationTeacher:occupation('2330','Secondary Education Teachers'),
  Lawyer:occupation('2611','Lawyers'),
  GeneralOfficeClerk:occupation('4110','General Office Clerks'),
  MedicalDoctors:occupation('221','Medical Doctors'),
  GeneralistMedicalPractitioner:occupation('2211','Generalist Medical Practitioners'),
  SpecialistMedicalPractitioner:occupation('2212','Specialist Medical Practitioners'),
  NursingProfessional:occupation('2221','Nursing Professionals'),
  HealthCareAssistant:occupation('5321','Health Care Assistants'),
  MidwiferyProfessional:occupation('2222','Midwifery Professionals'),
  ParamedicalPractitioner:occupation('2240','Paramedical Practitioners'),
  Veterinarian:occupation('2250','Veterinarians'),
  Dentist:occupation('2261','Dentists'),
  Pharmacist:occupation('2262','Pharmacists'),
  Biologist:occupation('2131','Biologists, Botanists, Zoologists and Related Professionals'),
  LifeScienceTechnician:occupation('3141','Life Science Technicians (excluding Medical)'),
  MedicalAndPathologyLaboratoryTechnician:occupation('3212','Medical and Pathology Laboratory Technicians'),
  PharmaceuticalTechnicianOrAssistant:occupation('3213','Pharmaceutical Technicians and Assistants'),
  VeterinaryTechnicianOrAssistant:occupation('3240','Veterinary Technicians and Assistants'),
  MedicalSecretary:occupation('3344','Medical Secretaries'),
  Receptionist:occupation('4226','Receptionists (general)'),
  AmbulanceWorker:occupation('3258','Ambulance Workers'),
  Firefighter:occupation('5411','Fire-fighters'),
  PoliceOfficer:occupation('5412','Police Officers'),
  SecurityGuard:occupation('5414','Security Guards'),
  OtherProtectiveServicesWorker:occupation('5419','Protective Services Workers Not Elsewhere Classified'),
  TravelAttendant:occupation('5111','Travel Attendants and Travel Stewards'),
  TransportConductor:occupation('5112','Transport Conductors'),
  TravelConsultantOrClerk:occupation('4221','Travel Consultants and Clerks'),
  StatisticalFinanceOrInsuranceClerk:occupation('4312','Statistical, Finance and Insurance Clerks'),
})

export type Isco08Occupation=typeof Isco08Occupations[keyof typeof Isco08Occupations]

/** Resolve an occupation code without interpreting it as a permission or accepting arbitrary role aliases. */
export function findIsco08Occupation(code:unknown):Isco08Occupation|undefined{
  if(typeof code!=='string')return undefined
  return Object.values(Isco08Occupations).find(coding=>coding.code===code.trim())
}
