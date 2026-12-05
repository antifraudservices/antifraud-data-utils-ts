// Flow contract: one cross-sector ISCO-08 catalog describes occupations independently of FHIR, sector policies, evidence verification and authorization; unknown codes never acquire an invented meaning.
import assert from 'node:assert/strict'
import test from 'node:test'
import * as catalog from '../dist/index.js'

test('owns the canonical dentistry occupation without a GDC dependency',()=>{
 assert.deepEqual(catalog.Isco08Occupations?.Dentist,{system:'http://www.ilo.org/public/english/bureau/stat/isco/isco08/',code:'2261',display:'Dentists'})
 assert.notEqual(catalog.Isco08Occupations?.Dentist?.code,catalog.Isco08Occupations?.MedicalDoctors?.code)
})

test('distinguishes health care assistants in supervised facilities from nursing professionals',()=>{
 assert.equal(catalog.Isco08Occupations.HealthCareAssistant?.code,'5321')
 assert.equal(catalog.findIsco08Occupation('5321')?.display,'Health Care Assistants')
 assert.notEqual(catalog.findIsco08Occupation('5321'),catalog.Isco08Occupations.NursingProfessional)
})

test('resolves only defined occupation codes without controller aliases',()=>{
 assert.equal(typeof catalog.findIsco08Occupation,'function')
 assert.equal(catalog.findIsco08Occupation('2261'),catalog.Isco08Occupations.Dentist)
 for(const code of ['RESPRSN','2261-extra','',undefined])assert.equal(catalog.findIsco08Occupation(code),undefined)
})

test('keeps the standard catalog immutable and free of permission decisions',()=>{
 assert.equal(Object.isFrozen(catalog.Isco08Occupations),true)
 for(const coding of Object.values(catalog.Isco08Occupations)){
  assert.equal(Object.isFrozen(coding),true)
  assert.deepEqual(Object.keys(coding).sort(),['code','display','system'])
 }
})

test('serves education, legal and administrative consumers from the same catalog',()=>{
 assert.equal(catalog.Isco08Occupations?.SecondaryEducationTeacher?.code,'2330')
 assert.equal(catalog.Isco08Occupations?.Lawyer?.code,'2611')
 assert.equal(catalog.Isco08Occupations?.GeneralOfficeClerk?.code,'4110')
})

test('recognizes exact WHO and HL7 system identifiers alongside existing compact and reverse-DNS aliases',()=>{
 assert.equal(typeof catalog.isIsco08CodingSystem,'function')
 assert.equal(catalog.Isco08Hl7CodingSystem,'urn:oid:2.16.840.1.113883.2.9.6.2.7')
 for(const system of [catalog.Isco08CodingSystem,catalog.Isco08Hl7CodingSystem,'ISCO-08','isco-08','org.ilo.isco','org.ilo.isco-08']) assert.equal(catalog.isIsco08CodingSystem(system),true)
 for(const system of ['',null,undefined,{},'unknown-isco-08',`${catalog.Isco08CodingSystem}extra`,catalog.Isco08CodingSystem.slice(0,-1),`${catalog.Isco08Hl7CodingSystem}.1`]) assert.equal(catalog.isIsco08CodingSystem(system),false)
 assert.equal(catalog.Isco08Occupations.Dentist.system,catalog.Isco08CodingSystem)
})

test('reads exact occupation codes from token searches and native Coding values without inventing a coding system',()=>{
 assert.equal(typeof catalog.readIsco08Code,'function')
 for(const system of [catalog.Isco08CodingSystem,catalog.Isco08Hl7CodingSystem,'ISCO-08','org.ilo.isco','org.ilo.isco-08']) {
  assert.equal(catalog.readIsco08Code(`${system}|2261`),'2261')
  assert.equal(catalog.readIsco08Code({system,code:'2261'}),'2261')
 }
 for(const value of ['2261','unknown|2261',`${catalog.Isco08Hl7CodingSystem}|2261|extra`,{system:catalog.Isco08Hl7CodingSystem,code:'2261-extra'},{system:catalog.Isco08Hl7CodingSystem,code:2261},{code:'2261'},null,undefined,{},Object.create({system:catalog.Isco08Hl7CodingSystem,code:'2261'})]) assert.equal(catalog.readIsco08Code(value),undefined)
})
