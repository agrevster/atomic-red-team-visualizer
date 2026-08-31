# Copyright (c) 2026 github.com/agrevster.
# This code is licensed under MIT license (see LICENSE.txt for details)
# pyright: basic

import argparse
from io import TextIOWrapper
from pathlib import Path
import sys
from typing import Optional, TypedDict, NotRequired
import json
from csv import DictReader, DictWriter

#
# Mitre ATT&CK Navigator types
#


# Used to represent the versions field of a Mitre ATT&CK Layer
class NavigatorLayerVersion(TypedDict):
    attack: NotRequired[str]
    navigator: str
    layer: NotRequired[str]


# Used to represent a piece of meta data
class NavigatorMetadata(TypedDict):
    name: str
    value: str


# Used to represent a divider
class NavigatorMetadataDivider(TypedDict):
    # If true, display a horizontal separator in the Metadata tooltip or Link context menu where this object occurs in the list
    divider: bool


# Used to represent a technique
# Converted from: https://github.com/mitre-attack/attack-navigator/blob/master/layers/spec/v4.5/layerformat.md
class NavigatorTechnique(TypedDict):
    techniqueID: str
    tactic: str
    comment: str
    enabled: bool
    color: str
    metadata: list[NavigatorMetadata | NavigatorMetadataDivider]
    showSubtechniques: bool


# Used to represent a Mitre ATT&CK Layer
# Converted from: https://github.com/mitre-attack/attack-navigator/blob/master/layers/spec/v4.5/layerformat.md
class NavigatorLayer(TypedDict):
    name: str
    versions: NavigatorLayerVersion
    domain: str
    techniques: list[NavigatorTechnique]
    description: NotRequired[str]


#
# Atomic Red Team Types
#


# Used to represent an Invoke-AtomicRunner CSV row
class ARTTestPlaybookCSVRow(TypedDict):
    order: int
    Technique: str
    TestName: str
    auto_generated_guid: str
    supported_platforms: str
    TimeoutSeconds: int
    InputArgs: str
    AtomicsFolder: str
    enabled: bool
    notes: str
    Tactic: str


class ARTTechnique(TypedDict):
    technique: str
    test_name: str
    guid: str
    executor: str


#
# Mitre ATT&CK STIX Parser
# Partially created by AI (I got lazy sorry ancestors)
#


# Used to represent the output of `create_mitre_mappings`
class MitreMappings(TypedDict):
    tactics: dict[str, MitreMappingTactic]
    techniques: dict[str, MitreMappingTechnique]
    tactics_order: dict[str, int]
    art_techniques: dict[str, list[ARTTechnique]]
    platform: str


class MitreMappingTechnique(TypedDict):
    name: str
    description: str
    url: str
    is_subtechnique: bool
    parent_technique: str
    tactics: list[str]
    platforms: list[str]
    deprecated: bool
    revoked: bool


class MitreMappingTactic(TypedDict):
    name: str
    shortname: str
    description: str
    url: str
    deprecated: bool


def find_mitre_attack_reference(obj: dict) -> Optional[dict]:
    for ref in obj.get("external_references", []):
        if ref["source_name"] == "mitre-attack":
            return ref
    return None


def create_mitre_mappings(
    file: TextIOWrapper, art_index_file: TextIOWrapper, platform: str
) -> MitreMappings:
    data = json.load(file)["objects"]

    tactics = {}
    techniques = {}
    tactics_order = {}
    art_techniques: dict[str, list[ARTTechnique]] = {}
    stix_id_to_mitre_id = {}

    # id -> attack_id, so subtechniques can resolve their parent's ATT&CK id and tactics can resolve order
    for obj in data:
        if obj["type"] == "attack-pattern":
            ref = find_mitre_attack_reference(obj)
            if ref and ref.get("external_id"):
                stix_id_to_mitre_id[obj["id"]] = ref["external_id"]
        elif obj["type"] == "x-mitre-tactic":
            ref = find_mitre_attack_reference(obj)
            if ref and ref.get("external_id"):
                stix_id_to_mitre_id[obj["id"]] = ref["external_id"]

    parent_of = {}
    for obj in data:
        if (
            obj["type"] == "relationship"
            and obj["relationship_type"] == "subtechnique-of"
        ):
            child = obj["source_ref"]
            parent = obj["target_ref"]
            if child in stix_id_to_mitre_id and parent in stix_id_to_mitre_id:
                parent_of[stix_id_to_mitre_id[child]] = stix_id_to_mitre_id[parent]

    for obj in data:
        if obj["type"] == "x-mitre-tactic":
            ref = find_mitre_attack_reference(obj)

            if not ref or not ref["external_id"]:
                continue

            tactics[ref["external_id"]] = {
                "name": obj["name"],
                "shortname": obj["x_mitre_shortname"],
                "description": obj["description"],
                "url": ref["url"],
                "deprecated": bool(obj.get("x_mitre_deprecated", False)),
            }

        elif obj["type"] == "attack-pattern":
            ref = find_mitre_attack_reference(obj)

            if not ref or not ref["external_id"]:
                continue

            attack_id = ref["external_id"]
            phase_names = [
                p["phase_name"]
                for p in obj.get("kill_chain_phases", [])
                if p["kill_chain_name"] == "mitre-attack"
            ]

            techniques[attack_id] = {
                "name": obj["name"],
                "description": obj["description"],
                "url": ref["url"],
                "is_subtechnique": bool(obj.get("x_mitre_is_subtechnique", False)),
                "parent_technique": parent_of.get(attack_id, None),
                "tactics": phase_names,
                "platforms": obj.get("x_mitre_platforms", []),
                "deprecated": bool(obj.get("x_mitre_deprecated", False)),
                "revoked": bool(obj.get("revoked", False)),
            }

    art_index = DictReader(
        art_index_file.readlines(),
    )

    # Create ART mappings
    for index in art_index:
        technique_number = index["Technique #"]
        # Multiple ART techniques (guids and names) for each technique
        if technique_number not in art_techniques:
            art_techniques[technique_number] = []
        art_techniques[technique_number].append(
            {
                "executor": index["Executor Name"],
                "guid": index["Test GUID"],
                "test_name": index["Test Name"],
                "technique": technique_number,
            }
        )

    # use x-mitre-matrix to create order of tactics
    for obj in data:
        if obj["type"] == "x-mitre-matrix":
            for index, stix in enumerate(obj["tactic_refs"]):
                tactics_order[tactics[stix_id_to_mitre_id[stix]]["shortname"]] = index
            break

    return {
        "tactics": tactics,
        "techniques": techniques,
        "tactics_order": tactics_order,
        "art_techniques": art_techniques,
        "platform": platform,
    }


#
# CLI
#


def create_mappings(args):
    output = args.output
    input = args.mitre_stix
    art_index = args.atomic_indexes
    platform = args.supported_platform

    output_f: TextIOWrapper = open(output, "w", encoding="utf-8")
    input_f: TextIOWrapper = open(input, "r", encoding="utf-8")
    art_index_f: TextIOWrapper = open(art_index, "r", encoding="utf-8")
    output_f.write(
        json.dumps(create_mitre_mappings(input_f, art_index_f, platform), indent=2)
    )
    output_f.close()
    input_f.close()
    art_index_f.close()

    print("Created mappings file...")


def layer_to_playbook(args):
    output_filename = args.output
    layer_filename = args.layer
    mappings_filename = args.mappings
    layer_colors = args.color
    timeout_seconds = args.timeout_seconds
    all_tests_for_technique = args.give_me_all_the_tests
    should_log_missing_tests = args.ignore_non_compatible_test_logs

    mappings_f = open(mappings_filename, "r", encoding="utf-8")
    layer_f = open(layer_filename, "r", encoding="utf-8")

    mappings: MitreMappings = json.load(mappings_f)
    layer: NavigatorLayer = json.load(layer_f)

    mappings_f.close()
    layer_f.close()

    output: list[ARTTestPlaybookCSVRow] = []
    # Maps GUID to tactic that used them
    used_guids: dict[str, str] = {}

    if layer["domain"] != "enterprise-attack":
        raise ValueError("Only the enterprise-attack framework is supported!")

    for technique in layer["techniques"]:
        if "color" in technique and technique["color"] in layer_colors:
            technique_mapping = mappings["techniques"][technique["techniqueID"]]
            test_name = (
                technique_mapping["name"]
                if not technique_mapping["is_subtechnique"]
                else f"{mappings["techniques"][technique_mapping["parent_technique"]]["name"]} - {technique_mapping["name"]}"
            )
            if technique["techniqueID"] not in mappings["art_techniques"]:
                # Should we log?
                if not should_log_missing_tests:
                    print(
                        f"\t- {test_name} does not have an associated Atomic Red Team test!"
                    )
                continue

            # Handle ART technique options
            art_tests_for_technique = mappings["art_techniques"][
                technique["techniqueID"]
            ]

            for art_test in art_tests_for_technique:
                art_test_name = f"{art_test["test_name"]}: {test_name}"
                art_test_guid = art_test["guid"]
                if art_test_guid in used_guids:
                    print(
                        f"= '{art_test_name}' is already in the playbook under a different tactic: '{used_guids[art_test_guid]}'"
                    )
                    continue
                if not all_tests_for_technique:
                    if (
                        input(
                            f"Would you like to include test: {art_test_name} ({art_test["executor"]}) in your playbook? (y/n)"
                        )
                        == "n"
                    ):
                        continue
                print(f"\t+ {art_test_name}")
                used_guids[art_test_guid] = technique["tactic"]
                output.append(
                    {
                        "TestName": art_test_name,
                        "InputArgs": "",
                        "Technique": technique["techniqueID"],
                        "TimeoutSeconds": timeout_seconds,
                        "order": 0,
                        "enabled": True,
                        "AtomicsFolder": "Public",
                        "notes": "Generated by artv.py",
                        "auto_generated_guid": art_test_guid,
                        "Tactic": technique["tactic"],
                        "supported_platforms": mappings["platform"],
                    }
                )
    output.sort(key=lambda x: mappings["tactics_order"][x["Tactic"]])

    for index, item in enumerate(output):
        item["order"] = index

    output_f = open(output_filename, "w", encoding="utf-8")

    dict_writer = DictWriter(
        output_f,
        fieldnames=ARTTestPlaybookCSVRow.__annotations__.keys(),
    )
    dict_writer.writeheader()
    dict_writer.writerows(output)

    output_f.close()

    print("Creating playbook file from mappings...")


def cli():
    parser = argparse.ArgumentParser(
        "Atomic-Red-Team-Visualizer",
        description="A CLI tool used to convert MITRE ATT&CK navigator layers to and from Atomic Red Team Playbooks.",
    )

    subparser = parser.add_subparsers(
        title="subcommands",
        required=True,
    )

    create_mappings_cmd = subparser.add_parser(
        name="create-mappings",
        description="Creates a mappings JSON file from the MITRE enterprise attack STIX JSON and an Atomic Red Team autogenerated index.",
    )
    create_mappings_cmd.add_argument(
        "--mitre-stix",
        help="The path to the MITRE ATT&CK STIX JSON file (enterprise-attack.json)",
        required=True,
        type=Path,
    )
    create_mappings_cmd.add_argument(
        "--atomic-indexes",
        help="The path to the Atomic Red Team indexes file, used as a list of all valid Atomic Tests for the given platform.",
        required=True,
        type=Path,
    )

    create_mappings_cmd.add_argument(
        "--supported-platform",
        help="Used to define what platform or OS the atomic playbook is meant for. You should use the same name as the index csv.",
        required=True,
    )

    create_mappings_cmd.add_argument(
        "--output", help="The path of the output JSON file", required=True, type=Path
    )
    create_mappings_cmd.set_defaults(func=create_mappings)

    layer_to_playbook_cmd = subparser.add_parser(
        "layer-to-playbook",
        description="Converts a MITRE ATT&CK Navigator layer into an Atomic Red Team Playbook",
    )

    layer_to_playbook_cmd.add_argument(
        "--output",
        help="The output Atomic Red Team Playbook CSV path",
        required=True,
        type=Path,
    )
    layer_to_playbook_cmd.add_argument(
        "--mappings",
        help="The path to the MITRE ATT&CK mappings generated by the create-mappings subcommand",
        required=True,
        type=Path,
    )
    layer_to_playbook_cmd.add_argument(
        "--layer",
        help="The path to the inputted MITRE ATT&CK Navigator layer file.",
        required=True,
        type=Path,
    )
    layer_to_playbook_cmd.add_argument(
        "--color",
        help="The hex color value of techniques that should be turned into an Atomic Red Team Playbook. This argument can be specified multiple times for multiple colors.",
        required=True,
        action="append",
    )

    layer_to_playbook_cmd.add_argument(
        "--timeout-seconds",
        help="Seconds to wait between before the test times out.",
        default=30,
        type=int,
    )

    layer_to_playbook_cmd.add_argument(
        "--ignore-non-compatible-test-logs",
        help="Ignores errors logged for techniques that do not have valid atomics.",
        action="store_true",
    )

    layer_to_playbook_cmd.add_argument(
        "--give-me-all-the-tests",
        help="Uses all available tests for a given technique, and does not prompt the user to choose. (Warning lots of tests!)",
        action="store_true",
    )

    layer_to_playbook_cmd.set_defaults(func=layer_to_playbook)

    args = parser.parse_args()

    if "func" in args:
        args.func(args)
    else:
        parser.print_help()


#
# TESTS
# basic tests to make sure I really don't break it this time
#

import unittest
import unittest.mock
import urllib.request
import os
import contextlib
import io


class Tests(unittest.TestCase):
    TEST_DIR = "test_files"
    WINDOWS_ART_INDEX = "https://raw.githubusercontent.com/redcanaryco/atomic-red-team/refs/heads/master/atomics/Indexes/Indexes-CSV/windows-index.csv"
    STIX = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/refs/heads/master/enterprise-attack/enterprise-attack.json"

    BASIC_LAYER = """
{
	"name": "layer",
	"versions": {
		"attack": "19",
		"navigator": "5.3.2",
		"layer": "4.5"
	},
	"domain": "enterprise-attack",
	"description": "",
	"filters": {
		"platforms": [
			"Windows",
			"IaaS",
			"Linux",
			"macOS",
			"SaaS",
			"ESXi",
			"Network Devices",
			"PRE",
			"Containers",
			"Office Suite",
			"Identity Provider"
		]
	},
	"sorting": 0,
	"layout": {
		"layout": "side",
		"aggregateFunction": "average",
		"showID": false,
		"showName": true,
		"showAggregateScores": false,
		"countUnscored": false,
		"expandedSubtechniques": "none"
	},
	"hideDisabled": false,
	"techniques": [
		{
			"techniqueID": "T1136",
			"tactic": "persistence",
			"color": "",
			"comment": "",
			"enabled": true,
			"metadata": [],
			"links": [],
			"showSubtechniques": true
		},
		{
			"techniqueID": "T1136.001",
			"tactic": "persistence",
			"color": "#e60d0d",
			"comment": "",
			"enabled": true,
			"metadata": [],
			"links": [],
			"showSubtechniques": false
		}
	],
	"gradient": {
		"colors": [
			"#ff6666ff",
			"#ffe766ff",
			"#8ec843ff"
		],
		"minValue": 0,
		"maxValue": 100
	},
	"legendItems": [],
	"metadata": [],
	"links": [],
	"showTacticRowBackground": false,
	"tacticRowBackground": "#dddddd",
	"selectTechniquesAcrossTactics": true,
	"selectSubtechniquesWithParent": false,
	"selectVisibleTechniques": false
}
    """
    MULTICOLOR_LAYER = """
{
	"name": "layer",
	"versions": {
		"attack": "19",
		"navigator": "5.3.2",
		"layer": "4.5"
	},
	"domain": "enterprise-attack",
	"description": "",
	"filters": {
		"platforms": [
			"Windows",
			"IaaS",
			"Linux",
			"macOS",
			"SaaS",
			"ESXi",
			"Network Devices",
			"PRE",
			"Containers",
			"Office Suite",
			"Identity Provider"
		]
	},
	"sorting": 0,
	"layout": {
		"layout": "side",
		"aggregateFunction": "average",
		"showID": false,
		"showName": true,
		"showAggregateScores": false,
		"countUnscored": false,
		"expandedSubtechniques": "none"
	},
	"hideDisabled": true,
	"techniques": [
		{
			"techniqueID": "T1059",
			"tactic": "execution",
			"color": "",
			"comment": "",
			"enabled": true,
			"metadata": [],
			"links": [],
			"showSubtechniques": true
		},
		{
			"techniqueID": "T1059.007",
			"tactic": "execution",
			"color": "#31a354",
			"comment": "",
			"enabled": true,
			"metadata": [],
			"links": [],
			"showSubtechniques": false
		},
		{
			"techniqueID": "T1136",
			"tactic": "persistence",
			"color": "",
			"comment": "",
			"enabled": true,
			"metadata": [],
			"links": [],
			"showSubtechniques": true
		},
		{
			"techniqueID": "T1136.001",
			"tactic": "persistence",
			"color": "#e60d0d",
			"comment": "",
			"enabled": true,
			"metadata": [],
			"links": [],
			"showSubtechniques": false
		}
	],
	"gradient": {
		"colors": [
			"#ff6666ff",
			"#ffe766ff",
			"#8ec843ff"
		],
		"minValue": 0,
		"maxValue": 100
	},
	"legendItems": [],
	"metadata": [],
	"links": [],
	"showTacticRowBackground": false,
	"tacticRowBackground": "#dddddd",
	"selectTechniquesAcrossTactics": true,
	"selectSubtechniquesWithParent": false,
	"selectVisibleTechniques": false
}
    """
    MULTI_TACTIC_TECHNIQUE_LAYER = """
    {
        "name": "layer",
        "versions": {
            "attack": "19",
            "navigator": "5.3.2",
            "layer": "4.5"
        },
        "domain": "enterprise-attack",
        "description": "",
        "filters": {
            "platforms": [
                "Windows",
                "IaaS",
                "Linux",
                "macOS",
                "SaaS",
                "ESXi",
                "Network Devices",
                "PRE",
                "Containers",
                "Office Suite",
                "Identity Provider"
            ]
        },
        "sorting": 0,
        "layout": {
            "layout": "side",
            "aggregateFunction": "average",
            "showID": false,
            "showName": true,
            "showAggregateScores": false,
            "countUnscored": false,
            "expandedSubtechniques": "none"
        },
        "hideDisabled": false,
        "techniques": [
            {
                "techniqueID": "T1543",
                "tactic": "persistence",
                "color": "",
                "comment": "",
                "enabled": true,
                "metadata": [],
                "links": [],
                "showSubtechniques": true
            },
            {
                "techniqueID": "T1543",
                "tactic": "privilege-escalation",
                "color": "",
                "comment": "",
                "enabled": true,
                "metadata": [],
                "links": [],
                "showSubtechniques": true
            },
            {
                "techniqueID": "T1543.003",
                "tactic": "persistence",
                "color": "#e60d0d",
                "comment": "",
                "enabled": true,
                "metadata": [],
                "links": [],
                "showSubtechniques": false
            },
            {
                "techniqueID": "T1543.003",
                "tactic": "privilege-escalation",
                "color": "#e60d0d",
                "comment": "",
                "enabled": true,
                "metadata": [],
                "links": [],
                "showSubtechniques": false
            }
        ],
        "gradient": {
            "colors": [
                "#ff6666ff",
                "#ffe766ff",
                "#8ec843ff"
            ],
            "minValue": 0,
            "maxValue": 100
        },
        "legendItems": [],
        "metadata": [],
        "links": [],
        "showTacticRowBackground": false,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": true,
        "selectSubtechniquesWithParent": false,
        "selectVisibleTechniques": false
    }
    """

    @staticmethod
    def download_file(url, filename):
        with urllib.request.urlopen(url) as response, open(filename, "wb") as out_file:
            # So we don't use too much memory downloading files
            while chunk := response.read(8192):
                out_file.write(chunk)

    @staticmethod
    @contextlib.contextmanager
    def mock_inputs(inputs: list[str]):
        with unittest.mock.patch("builtins.input", side_effect=inputs) as mock_input:
            yield mock_input

    @staticmethod
    def mock_cli_args(args: list[str]):
        out, err = io.StringIO(), io.StringIO()
        with unittest.mock.patch.object(
            sys, "argv", ["artv.py", *args]
        ), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            cli()
        return out.getvalue(), err.getvalue()

    @staticmethod
    def write_file_to_test_dir(filename: str, content: str):
        with open(os.path.join(Tests.TEST_DIR, filename), "w") as file:
            file.write(content)

    @classmethod
    def setUpClass(cls):
        test_prereq_exists = lambda path: os.path.exists(
            os.path.join(cls.TEST_DIR, path)
        )
        if not test_prereq_exists("."):
            os.mkdir(cls.TEST_DIR)
        if not test_prereq_exists("windows_art_index.csv"):
            Tests.download_file(
                cls.WINDOWS_ART_INDEX,
                os.path.join(cls.TEST_DIR, "windows_art_index.csv"),
            )
        if not test_prereq_exists("mitre_index.json"):
            Tests.download_file(
                cls.STIX, os.path.join(cls.TEST_DIR, "mitre_index.json")
            )

        if not test_prereq_exists("layer_basic.json"):
            Tests.write_file_to_test_dir("layer_basic.json", cls.BASIC_LAYER)

        if not test_prereq_exists("layer_multi_tactic_techniques.json"):
            Tests.write_file_to_test_dir(
                "layer_multi_tactic_techniques.json", cls.MULTI_TACTIC_TECHNIQUE_LAYER
            )

        if not test_prereq_exists("layer_multicolor.json"):
            Tests.write_file_to_test_dir("layer_multicolor.json", cls.MULTICOLOR_LAYER)

    @unittest.expectedFailure
    def test_no_args_returns_help(self):
        Tests.mock_cli_args([])

    def test_create_mappings(self):
        out, _ = Tests.mock_cli_args(
            [
                "create-mappings",
                "--mitre-stix",
                os.path.join(self.TEST_DIR, "mitre_index.json"),
                "--supported-platform",
                "windows",
                "--output",
                os.path.join(self.TEST_DIR, "mappings.json"),
                "--atomic-indexes",
                os.path.join(self.TEST_DIR, "windows_art_index.csv"),
            ]
        )
        self.assertIn("Created mappings file...", out)
        self.assertTrue(os.path.exists(os.path.join(self.TEST_DIR, "mappings.json")))
        mappings_file = open(os.path.join(self.TEST_DIR, "mappings.json"))
        mappings_json = json.load(mappings_file)
        for field in MitreMappings.__annotations__.keys():
            self.assertIn(field, mappings_json)
            self.assertTrue(len(mappings_json[field]) > 0)
        mappings_file.close()

    def test_layer_to_playbook_basic(self):
        args = ["n" for _ in range(10)]
        args.insert(0, "y")

        with Tests.mock_inputs(args):
            out, _ = Tests.mock_cli_args(
                [
                    "layer-to-playbook",
                    "--mappings",
                    os.path.join(self.TEST_DIR, "mappings.json"),
                    "--layer",
                    os.path.join(self.TEST_DIR, "layer_basic.json"),
                    "--color",
                    "#e60d0d",
                    "--output",
                    os.path.join(self.TEST_DIR, "mappings_basic.csv"),
                ]
            )
            self.assertIn("Creating playbook file from mappings...", out)
            self.assertTrue(
                os.path.exists(os.path.join(self.TEST_DIR, "mappings_basic.csv"))
            )
            with open(os.path.join(self.TEST_DIR, "mappings_basic.csv")) as file:
                mappings_reader = DictReader(
                    file.readlines(),
                )

                for mapping in mappings_reader:
                    self.assertEqual(mapping["order"], "0")
                    self.assertEqual(mapping["enabled"], "True")
                    self.assertEqual(mapping["Technique"], "T1136.001")
                    self.assertEqual(mapping["TimeoutSeconds"], "30")
                    self.assertEqual(mapping["supported_platforms"], "windows")
                    self.assertEqual(mapping["Tactic"], "persistence")

    def test_layer_to_playbook_none_with_color(self):
        out, _ = Tests.mock_cli_args(
            [
                "layer-to-playbook",
                "--mappings",
                os.path.join(self.TEST_DIR, "mappings.json"),
                "--layer",
                os.path.join(self.TEST_DIR, "layer_basic.json"),
                "--color",
                "#FFFFFF",
                "--output",
                os.path.join(self.TEST_DIR, "playbook_none.csv"),
            ]
        )
        self.assertIn("Creating playbook file from mappings...", out)
        self.assertTrue(
            os.path.exists(os.path.join(self.TEST_DIR, "playbook_none.csv"))
        )
        with open(os.path.join(self.TEST_DIR, "playbook_none.csv")) as file:
            lines = file.readlines()
            self.assertLessEqual(len(lines), 2)

    def test_layer_to_playbook_multi_color(self):
        args = ["y" for _ in range(10)]

        with Tests.mock_inputs(args):
            out, _ = Tests.mock_cli_args(
                [
                    "layer-to-playbook",
                    "--mappings",
                    os.path.join(self.TEST_DIR, "mappings.json"),
                    "--layer",
                    os.path.join(self.TEST_DIR, "layer_multicolor.json"),
                    "--color",
                    "#e60d0d",
                    "--color",
                    "#31a354",
                    "--output",
                    os.path.join(self.TEST_DIR, "playbook_multicolor.csv"),
                ]
            )
            self.assertIn("Creating playbook file from mappings...", out)
            self.assertTrue(
                os.path.exists(os.path.join(self.TEST_DIR, "playbook_multicolor.csv"))
            )
            with open(os.path.join(self.TEST_DIR, "playbook_multicolor.csv")) as file:
                playbook_reader = DictReader(
                    file.readlines(),
                )
                valid_techniques = ["T1059.007", "T1136.001"]
                found_159 = False
                found_136 = False

                for i, playbook_line in enumerate(playbook_reader):
                    technique = playbook_line["Technique"]
                    self.assertEqual(playbook_line["order"], str(i))
                    self.assertEqual(playbook_line["enabled"], "True")
                    self.assertIn(technique, valid_techniques)
                    self.assertEqual(playbook_line["supported_platforms"], "windows")
                    if technique == "T1059.007":
                        found_159 = True
                    elif technique == "T1136.001":
                        found_136 = True

                self.assertTrue(found_136 and found_159)

    def test_layer_to_playbook_all_the_tests(self):
        out, _ = Tests.mock_cli_args(
            [
                "layer-to-playbook",
                "--mappings",
                os.path.join(self.TEST_DIR, "mappings.json"),
                "--layer",
                os.path.join(self.TEST_DIR, "layer_basic.json"),
                "--color",
                "#e60d0d",
                "--give-me-all-the-tests",
                "--output",
                os.path.join(self.TEST_DIR, "playbook_all.csv"),
            ]
        )
        self.assertIn("Creating playbook file from mappings...", out)
        self.assertTrue(os.path.exists(os.path.join(self.TEST_DIR, "playbook_all.csv")))
        with open(os.path.join(self.TEST_DIR, "playbook_all.csv")) as file:
            self.assertTrue(len(file.readlines()) > 3)

    def test_layer_to_playbook_with_tactics_in_two_techniques(self):
        args = ["y" for _ in range(50)]

        with Tests.mock_inputs(args):
            out, _ = Tests.mock_cli_args(
                [
                    "layer-to-playbook",
                    "--mappings",
                    os.path.join(self.TEST_DIR, "mappings.json"),
                    "--layer",
                    os.path.join(self.TEST_DIR, "layer_multi_tactic_techniques.json"),
                    "--color",
                    "#e60d0d",
                    "--output",
                    os.path.join(self.TEST_DIR, "playbook_multi_tactic_techniques.csv"),
                ]
            )
            self.assertIn("Creating playbook file from mappings...", out)
            self.assertTrue(
                os.path.exists(
                    os.path.join(self.TEST_DIR, "playbook_multi_tactic_techniques.csv")
                )
            )
            with open(
                os.path.join(self.TEST_DIR, "playbook_multi_tactic_techniques.csv")
            ) as file:
                lines = file.readlines()
                self.assertTrue(len(lines) > 4)  # Assert there is some data

                test_guids: set[str] = set()

                playbook_reader = DictReader(
                    lines,
                )

                for i, playbook in enumerate(playbook_reader):
                    technique = playbook["Technique"]
                    self.assertEqual(playbook["order"], str(i))
                    self.assertEqual(playbook["enabled"], "True")
                    self.assertEqual(technique, "T1543.003")
                    self.assertEqual(playbook["supported_platforms"], "windows")
                    # Ensure we don't have duplicate tests
                    self.assertNotIn(
                        playbook["auto_generated_guid"],
                        test_guids,
                        "We should not have duplicate atomics for when a technique appears in multiple tactics",
                    )
                    test_guids.add(playbook["auto_generated_guid"])


if __name__ == "__main__":
    cli()
