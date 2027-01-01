// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// isRedshiftModelForm distinguishes Redshift's CREATE MODEL forms from
// BigQuery's MODEL options and query syntax and the generic utility fallback.
func (p *Parser) isRedshiftModelForm() bool { return p.isRedshiftModelFormAt(p.currentPos) }

func (p *Parser) isRedshiftModelFormAt(model int) bool {
	afterName := p.nameEnd(model + 1)
	switch p.utilityWord(afterName) {
	case "FROM", "FUNCTION":
		return p.topLevelWord(afterName+1, "IAM_ROLE") >= 0
	}
	return false
}

// parseRedshiftCreateModel reads CREATE MODEL. A clause it does not know
// leaves the statement as written, marked as not fully checked.
func (p *Parser) parseRedshiftCreateModel() (ast.Statement, error) {
	start, saved := p.currentPos, p.snapshotState()
	model, err := p.parseRedshiftModelClauses()
	if err == nil && (p.atEnd() || p.isType(models.TokenTypeSemicolon)) || !p.isRedshiftModelFormAt(start+1) {
		return model, err
	}
	p.restoreState(saved)
	p.seek(start)
	return p.parseVerbatimFrom(start, "CREATE MODEL")
}

func (p *Parser) parseRedshiftModelClauses() (ast.Statement, error) {
	p.advance() // CREATE
	p.advance() // MODEL
	s := &ast.RedshiftCreateModelStatement{}
	var ok bool
	if s.Name, ok = p.decodeObjectName(); !ok {
		return nil, p.expectedError("model name")
	}
	if p.acceptWords("FROM") {
		if err := p.parseRedshiftModelSource(s); err != nil {
			return nil, err
		}
	}
	if err := p.parseRedshiftModelFunction(s); err != nil {
		return nil, err
	}
	if !p.acceptWords("IAM_ROLE") {
		return nil, p.expectedError("IAM_ROLE")
	}
	s.DefaultIAMRole = p.acceptWords("DEFAULT")
	if !s.DefaultIAMRole {
		if !p.isStringLiteral() {
			return nil, p.expectedError("DEFAULT or IAM role ARN string")
		}
		s.IAMRole = p.newStringLiteral(p.parseStringLiteral())
	}
	if err := p.parseRedshiftModelTrainingOptions(s); err != nil {
		return nil, err
	}
	if p.acceptWords("SETTINGS") {
		var err error
		s.Settings, err = p.parseRedshiftModelOptions(false)
		if err != nil {
			return nil, err
		}
	} else if s.TrainingQuery != nil || s.TrainingTable.Name != "" {
		return nil, p.expectedError("SETTINGS for model training")
	}
	return s, nil
}

func (p *Parser) parseRedshiftModelSource(s *ast.RedshiftCreateModelStatement) error {
	switch {
	case p.matchType(models.TokenTypeLParen):
		query, err := p.parseQueryExpression("SELECT")
		if err != nil {
			return err
		}
		if !p.matchType(models.TokenTypeRParen) {
			return p.expectedError(") after model training query")
		}
		s.TrainingQuery = query
	case p.isStringLiteral():
		s.ModelLocation = p.newStringLiteral(p.parseStringLiteral())
	default:
		var ok bool
		if s.TrainingTable, ok = p.decodeObjectName(); !ok {
			return p.expectedError("training table, query or model artifact")
		}
	}
	if s.ModelLocation == nil && p.acceptWords("TARGET") {
		s.Target = p.parseColumnName()
		if s.Target == nil {
			return p.expectedError("target column")
		}
	}
	return nil
}

func (p *Parser) parseRedshiftModelFunction(s *ast.RedshiftCreateModelStatement) error {
	if !p.acceptWords("FUNCTION") {
		return p.expectedError("FUNCTION")
	}
	var ok bool
	if s.Function, ok = p.decodeObjectName(); !ok {
		return p.expectedError("prediction function name")
	}
	if p.matchType(models.TokenTypeLParen) {
		s.ParameterTypes = []string{}
		for !p.isType(models.TokenTypeRParen) {
			typ, err := p.parseDataType()
			if err != nil {
				return err
			}
			s.ParameterTypes = append(s.ParameterTypes, typ)
			if !p.matchType(models.TokenTypeComma) {
				break
			}
			if p.isType(models.TokenTypeRParen) {
				return p.expectedError("another function parameter type")
			}
		}
		if !p.matchType(models.TokenTypeRParen) {
			return p.expectedError(") after function parameter types")
		}
	}
	if p.acceptWords("RETURNS") {
		var err error
		s.ReturnType, err = p.parseDataType()
		if err != nil {
			return err
		}
	}
	if p.acceptWords("SAGEMAKER") {
		if !p.isStringLiteral() {
			return p.expectedError("SageMaker endpoint name string")
		}
		s.SageMaker = p.newStringLiteral(p.parseStringLiteral())
	}
	if s.TrainingQuery == nil && s.TrainingTable.Name == "" && s.ModelLocation == nil && s.SageMaker == nil {
		return p.expectedError("FROM source or SAGEMAKER endpoint")
	}
	return nil
}

func (p *Parser) parseRedshiftModelTrainingOptions(s *ast.RedshiftCreateModelStatement) error {
	if p.acceptWords("AUTO") {
		if s.Auto = p.redshiftModelToggle(); s.Auto == "" {
			return p.expectedError("ON or OFF after AUTO")
		}
	}
	if p.acceptWords("MODEL_TYPE") {
		s.ModelType = p.wordAt(0)
		switch s.ModelType {
		case "XGBOOST", "MLP", "LINEAR_LEARNER", "KMEANS", "FORECAST":
			p.advance()
		default:
			return p.expectedError("XGBOOST, MLP, LINEAR_LEARNER, KMEANS or FORECAST")
		}
	}
	if p.acceptWords("PROBLEM_TYPE") {
		s.ProblemType = p.wordAt(0)
		switch s.ProblemType {
		case "REGRESSION", "BINARY_CLASSIFICATION", "MULTICLASS_CLASSIFICATION":
			p.advance()
		default:
			return p.expectedError("REGRESSION, BINARY_CLASSIFICATION or MULTICLASS_CLASSIFICATION")
		}
	}
	if p.acceptWords("OBJECTIVE") {
		if !p.isStringLiteral() {
			return p.expectedError("objective string")
		}
		s.Objective = p.newStringLiteral(p.parseStringLiteral())
	}
	if p.acceptWords("PREPROCESSORS") {
		if !p.isStringLiteral() {
			return p.expectedError("preprocessors string")
		}
		s.Preprocessors = p.newStringLiteral(p.parseStringLiteral())
	}
	if p.acceptWords("HYPERPARAMETERS") {
		if !p.acceptWords("DEFAULT", "EXCEPT") {
			return p.expectedError("DEFAULT EXCEPT after HYPERPARAMETERS")
		}
		var err error
		s.Hyperparameters, err = p.parseRedshiftModelOptions(true)
		return err
	}
	return nil
}

func (p *Parser) redshiftModelToggle() string {
	word := p.wordAt(0)
	if word == "ON" || word == "OFF" {
		p.advance()
		return word
	}
	return ""
}

func (p *Parser) parseRedshiftModelOptions(hyperparameters bool) ([]ast.RedshiftModelOption, error) {
	if !p.matchType(models.TokenTypeLParen) {
		return nil, p.expectedError("( before model options")
	}
	var options []ast.RedshiftModelOption
	for {
		word := p.wordAt(0)
		if word == "" {
			return nil, p.expectedError("model option name")
		}
		opt := ast.RedshiftModelOption{Name: word}
		if hyperparameters {
			opt.Name = p.currentToken.Token.Value
		}
		p.advance()
		switch {
		case hyperparameters && (p.isStringLiteral() || p.isNumericLiteral()):
			fallthrough
		case (word == "S3_BUCKET" || word == "KMS_KEY_ID") && p.isStringLiteral(),
			(word == "MAX_RUNTIME" || word == "MAX_CELLS") && p.isNumericLiteral() &&
				isDecimalDigitString(p.currentToken.Token.Value):
			var err error
			opt.Value, err = p.parsePrimaryExpression()
			if err != nil {
				return nil, err
			}
		case word == "S3_GARBAGE_COLLECT":
			if opt.Toggle = p.redshiftModelToggle(); opt.Toggle == "" {
				return nil, p.expectedError("ON or OFF after S3_GARBAGE_COLLECT")
			}
		default:
			return nil, p.expectedError("value for a model option")
		}
		options = append(options, opt)
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after model options")
	}
	return options, nil
}
